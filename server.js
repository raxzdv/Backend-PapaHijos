require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { correoCodigo, correoBienvenida, correoPasswordCambiada, correoAlertaPadres, correoCodigoLogin, correoSalidaHijo, correoBusquedaApagada } = require('./mailer');
const { analizarTexto } = require('./riesgo');

if (!process.env.JWT_SECRET) { console.error('Falta la variable JWT_SECRET'); process.exit(1); }
if (process.env.JWT_SECRET.length < 32) { console.error('JWT_SECRET debe tener al menos 32 caracteres aleatorios.'); process.exit(1); }

const app = express();
const PORT = process.env.PORT || 10000;
app.set('trust proxy', 1);
app.use(cors({ origin: false })); // la app nativa no usa CORS; cerrado para reducir superficie
app.use(express.json({ limit: '50kb' }));
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  next();
});

const dbUrl = process.env.DATABASE_URL || '';
const esLocal = /localhost|127\.0\.0\.1/.test(dbUrl);
// Con DB_CA (certificado de la base) se verifica el servidor; sin él, la conexión cifra pero no verifica.
const dbCA = process.env.DB_CA ? process.env.DB_CA.replace(/\\n/g, '\n') : null;
if (!esLocal && !dbCA) console.warn('[seguridad] Falta DB_CA: la conexión a la base no verifica el certificado del servidor.');
const pool = new Pool({ connectionString: dbUrl, ssl: esLocal ? false : dbCA ? { ca: dbCA, rejectUnauthorized: true } : { rejectUnauthorized: false } });

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Validadores de entrada: rechazan tipos inesperados y textos enormes antes de tocar la base.
const cadena = (v, max) => (typeof v === 'string' && v.trim().length > 0 && v.length <= max ? v : null);
const numeroEn = (v, min, max) => (typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max ? v : null);

// Valida el token y que no haya sido invalidado (cambio de contraseña en otro dispositivo).
async function autenticar(req, res, next) {
  const h = req.headers['authorization'];
  if (!h) return res.status(401).json({ error: 'Token requerido' });
  const token = h.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token inválido' });
  const expirada = () => res.status(403).json({ error: 'Sesión expirada, vuelve a iniciar sesión' });
  let payload;
  try { payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] }); } catch { return expirada(); }
  try {
    const r = await pool.query('SELECT sesion_version FROM usuarios WHERE id = $1', [payload.id]);
    if (!r.rows[0] || (payload.v ?? 1) !== r.rows[0].sesion_version) return expirada();
  } catch (err) { console.error(err); return res.status(500).json({ error: 'Error interno' }); }
  req.usuario = payload;
  next();
}

// Contraseñas: mínimo 8, con letras y números, sin ser comunes ni contener el correo.
const CONTRASENAS_COMUNES = ['12345678', '123456789', 'password', 'password1', 'qwerty123', 'contrasena', 'contraseña', 'lazzo1234', 'abc12345', '11111111', '00000000'];
function errorPassword(p, correo = '') {
  const s = String(p);
  if (s.length < 8) return 'La contraseña debe tener al menos 8 caracteres';
  if (s.length > 128) return 'La contraseña es demasiado larga';
  if (!/[A-Za-z]/.test(s) || !/\d/.test(s)) return 'La contraseña debe tener letras y números';
  if (CONTRASENAS_COMUNES.includes(s.toLowerCase())) return 'Esa contraseña es muy común. Elige otra';
  const usuario = String(correo).split('@')[0].toLowerCase();
  if (usuario.length >= 4 && s.toLowerCase().includes(usuario)) return 'La contraseña no puede contener tu correo';
  return null;
}
const soloPadres = (req, res, next) => (req.usuario.rol !== 'padre' ? res.status(403).json({ error: 'Solo padres' }) : next());
const soloHijos = (req, res, next) => (req.usuario.rol !== 'hijo' ? res.status(403).json({ error: 'Solo hijos' }) : next());
const firmar = (u) => jwt.sign({ id: u.id, email: u.email, rol: u.rol, v: u.sesion_version ?? 1 }, process.env.JWT_SECRET, { expiresIn: '7d', algorithm: 'HS256' });

// ---------- Utilidades de seguridad ----------
const ALFA_REC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const nuevoRecuperacion = () => Array.from({ length: 10 }, () => ALFA_REC[crypto.randomInt(ALFA_REC.length)]).join('');
const limpiarCodigo = (c) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const intentos = new Map();
function limitar(clave, max = 5, ventanaMs = 15 * 60 * 1000) {
  const ahora = Date.now();
  const fila = (intentos.get(clave) || []).filter((t) => ahora - t < ventanaMs);
  if (fila.length >= max) { intentos.set(clave, fila); return false; }
  fila.push(ahora); intentos.set(clave, fila); return true;
}
// Evita que el mapa de intentos crezca sin límite bajo ataque: borra las llaves sin intentos en la última hora.
setInterval(() => {
  const ahora = Date.now();
  for (const [k, v] of intentos) if (!v.some((t) => ahora - t < 60 * 60 * 1000)) intentos.delete(k);
}, 10 * 60 * 1000).unref();

// Crea lo que falte en la base de datos al arrancar (no borra nada).
async function prepararBD() {
  try {
    await pool.query(`
      ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS codigo TEXT UNIQUE;
      ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS recuperacion TEXT;
      ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS reset_codigo TEXT;
      ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS reset_expira TIMESTAMP WITH TIME ZONE;
      ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS login_codigo TEXT;
      ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS login_expira TIMESTAMP WITH TIME ZONE;
      ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS sesion_version INTEGER DEFAULT 1;
      ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS pais TEXT;
      ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS idioma TEXT DEFAULT 'es';
      CREATE TABLE IF NOT EXISTS auditoria (id SERIAL PRIMARY KEY, usuario_id UUID, accion TEXT NOT NULL, ip TEXT, creado_en TIMESTAMP WITH TIME ZONE DEFAULT NOW());
      CREATE TABLE IF NOT EXISTS alertas_ia (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        hijo_id UUID REFERENCES usuarios(id) ON DELETE CASCADE,
        texto TEXT,
        riesgo TEXT CHECK (riesgo IN ('bajo', 'medio', 'alto')),
        palabras_detectadas TEXT[],
        creado_en TIMESTAMP WITH TIME ZONE DEFAULT NOW()
      );
      ALTER TABLE alertas_ia ADD COLUMN IF NOT EXISTS categoria TEXT;
      ALTER TABLE alertas_ia ADD COLUMN IF NOT EXISTS notificada BOOLEAN DEFAULT FALSE;

      CREATE TABLE IF NOT EXISTS uso_apps_diario (
        hijo_id UUID REFERENCES usuarios(id) ON DELETE CASCADE,
        dia DATE NOT NULL,
        paquete TEXT NOT NULL,
        nombre TEXT,
        minutos INTEGER NOT NULL CHECK (minutos >= 0),
        actualizado_en TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        PRIMARY KEY (hijo_id, dia, paquete)
      );
      CREATE TABLE IF NOT EXISTS busqueda_estado (
        hijo_id UUID PRIMARY KEY REFERENCES usuarios(id) ON DELETE CASCADE,
        activo BOOLEAN NOT NULL,
        actualizado_en TIMESTAMP WITH TIME ZONE DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS avisos_padres (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        padre_id UUID REFERENCES usuarios(id) ON DELETE CASCADE,
        hijo_id UUID REFERENCES usuarios(id) ON DELETE CASCADE,
        tipo TEXT NOT NULL,
        visto BOOLEAN DEFAULT FALSE,
        creado_en TIMESTAMP WITH TIME ZONE DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS idx_avisos_padre ON avisos_padres(padre_id, visto);
    `);
    console.log('Base de datos lista');
  } catch (e) { console.error('No se pudo preparar la base de datos:', e.message); }
}

// ---------- AUTH ----------
const PAISES_VALIDOS = ['MX', 'US', 'CA', 'ES', 'PT', 'FR', 'BR', 'AR', 'BO', 'CL', 'CO', 'CR', 'CU', 'DO', 'EC', 'SV', 'GT', 'HN', 'NI', 'PA', 'PY', 'PE', 'UY', 'VE', 'OT'];
const IDIOMAS_VALIDOS = ['es', 'en'];

app.post('/api/auth/register', async (req, res) => {
  try {
    const { nombre, email, password, rol, pais, idioma } = req.body;
    if (!PAISES_VALIDOS.includes(pais)) return res.status(400).json({ error: 'Elige tu país' });
    const idiomaCuenta = IDIOMAS_VALIDOS.includes(idioma) ? idioma : 'es';
    if (!cadena(nombre, 100) || !cadena(email, 254) || typeof password !== 'string' || !password || !rol) return res.status(400).json({ error: 'Faltan campos' });
    if (!['padre', 'hijo'].includes(rol)) return res.status(400).json({ error: 'Rol inválido' });
    if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Correo inválido' });
    const correo = email.trim().toLowerCase();
    const errPw = errorPassword(password, correo);
    if (errPw) return res.status(400).json({ error: errPw });
    if (!limitar('reg-ip:' + req.ip, 20, 60 * 60 * 1000)) return res.status(429).json({ error: 'Demasiados registros desde tu red. Intenta más tarde.' });
    const existe = await pool.query('SELECT id FROM usuarios WHERE email = $1', [correo]);
    if (existe.rows.length > 0) return res.status(409).json({ error: 'Correo ya registrado' });
    const hash = await bcrypt.hash(password, 12);
    const rec = nuevoRecuperacion();
    const r = await pool.query(
      'INSERT INTO usuarios (nombre, email, password, rol, recuperacion, pais, idioma) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, nombre, email, rol, sesion_version',
      [nombre.trim(), correo, hash, rol, await bcrypt.hash(rec, 12), pais, idiomaCuenta]
    );
    correoBienvenida(r.rows[0]); // sin await: no retrasa el registro
    res.json({ token: firmar(r.rows[0]), usuario: r.rows[0], codigoRecuperacion: rec });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// Registro de auditoría: quién hizo qué y desde qué IP. Nunca guarda contraseñas ni códigos.
async function registrar(usuarioId, accion, req) {
  try { await pool.query('INSERT INTO auditoria (usuario_id, accion, ip) VALUES ($1,$2,$3)', [usuarioId || null, accion, req.ip]); }
  catch (err) { console.error('[auditoria]', err.message); }
}

// Cambia país e idioma de la cuenta.
app.post('/api/auth/preferencias', autenticar, async (req, res) => {
  try {
    const { pais, idioma } = req.body;
    if (pais !== undefined) {
      if (!PAISES_VALIDOS.includes(pais)) return res.status(400).json({ error: 'País inválido' });
      await pool.query('UPDATE usuarios SET pais = $1 WHERE id = $2', [pais, req.usuario.id]);
    }
    if (idioma !== undefined) {
      if (!IDIOMAS_VALIDOS.includes(idioma)) return res.status(400).json({ error: 'Idioma inválido' });
      await pool.query('UPDATE usuarios SET idioma = $1 WHERE id = $2', [idioma, req.usuario.id]);
    }
    res.json({ ok: true });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// Cerrar sesión en todos los dispositivos: invalida los tokens anteriores.
app.post('/api/auth/cerrar-sesiones', autenticar, async (req, res) => {
  try {
    const { password } = req.body;
    if (!limitar('pw:' + req.usuario.id)) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
    const r0 = await pool.query('SELECT password FROM usuarios WHERE id = $1', [req.usuario.id]);
    if (!r0.rows[0] || !password || !(await bcrypt.compare(String(password), r0.rows[0].password))) {
      return res.status(401).json({ error: 'Contraseña incorrecta' });
    }
    const act = await pool.query(
      'UPDATE usuarios SET sesion_version = sesion_version + 1 WHERE id = $1 RETURNING id, nombre, email, rol, sesion_version',
      [req.usuario.id]);
    await registrar(req.usuario.id, 'sesiones_cerradas', req);
    res.json({ mensaje: 'Sesiones cerradas', token: firmar(act.rows[0]) });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// Eliminar cuenta: exige la contraseña y borra los datos personales de la familia.
app.post('/api/auth/eliminar-cuenta', autenticar, async (req, res) => {
  try {
    const { password } = req.body;
    if (!limitar('pw:' + req.usuario.id)) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
    const r = await pool.query('SELECT password FROM usuarios WHERE id = $1', [req.usuario.id]);
    const u = r.rows[0];
    if (!u || !password || !(await bcrypt.compare(String(password), u.password))) {
      return res.status(401).json({ error: 'Contraseña incorrecta' });
    }
    await registrar(req.usuario.id, 'cuenta_eliminada', req);
    await pool.query('DELETE FROM dispositivos WHERE usuario_id = $1', [req.usuario.id]);
    await pool.query('DELETE FROM alertas_ia WHERE hijo_id = $1', [req.usuario.id]);
    await pool.query('DELETE FROM vinculaciones WHERE padre_id = $1 OR hijo_id = $1', [req.usuario.id]);
    await pool.query('DELETE FROM usuarios WHERE id = $1', [req.usuario.id]);
    res.json({ mensaje: 'Cuenta eliminada' });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// Oculta parte del correo para mostrarlo en la app: ma***@correo.com
const enmascarar = (c) => String(c).replace(/^(.).*(@.*)$/, (_, p, d) => `${p}***${d}`);

// Paso 1: revisa la contraseña y envía un código de 6 dígitos al correo.
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!cadena(email, 254) || typeof password !== 'string' || password.length > 256) return res.status(400).json({ error: 'Faltan campos' });
    const correo = String(email).trim().toLowerCase();
    if (!limitar('login-ip:' + req.ip, 30)) return res.status(429).json({ error: 'Demasiados intentos desde tu red. Espera 15 minutos.' });
    if (!limitar(`login:${correo}`, 10)) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });

    const r = await pool.query('SELECT * FROM usuarios WHERE email = $1', [correo]);
    const u = r.rows[0];
    if (!u || !(await bcrypt.compare(password, u.password))) {
      if (u) await registrar(u.id, 'login_fallido', req);
      return res.status(401).json({ error: 'Credenciales incorrectas' });
    }

    const codigo = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
    await pool.query("UPDATE usuarios SET login_codigo = $1, login_expira = NOW() + INTERVAL '10 minutes' WHERE id = $2",
      [await bcrypt.hash(codigo, 12), u.id]);
    const enviado = await correoCodigoLogin(u, codigo, 10);
    if (!enviado) return res.status(503).json({ error: 'No pudimos enviar el código. Intenta más tarde.' });

    res.json({ paso: 'verificar', correo: enmascarar(u.email) });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// Paso 2: valida el código y abre la sesión.
app.post('/api/auth/verificar-login', async (req, res) => {
  try {
    const correo = String(req.body.email || '').trim().toLowerCase();
    const codigo = String(req.body.codigo || '').replace(/\D/g, '');
    if (!correo || codigo.length !== 6) return res.status(400).json({ error: 'Escribe el código de 6 dígitos' });
    if (!limitar('2fa-ip:' + req.ip, 30)) return res.status(429).json({ error: 'Demasiados intentos desde tu red. Espera 15 minutos.' });
    if (!limitar(`2fa:${correo}`, 5)) return res.status(429).json({ error: 'Demasiados intentos. Pide un código nuevo en unos minutos.' });

    const r = await pool.query('SELECT * FROM usuarios WHERE email = $1', [correo]);
    const u = r.rows[0];
    const vigente = u && u.login_codigo && u.login_expira && new Date(u.login_expira) > new Date();
    if (!vigente || !(await bcrypt.compare(codigo, u.login_codigo))) {
      return res.status(401).json({ error: 'Código incorrecto o vencido' });
    }
    await pool.query('UPDATE usuarios SET login_codigo = NULL, login_expira = NULL WHERE id = $1', [u.id]);
    await registrar(u.id, 'login', req);
    res.json({ token: firmar(u), usuario: { id: u.id, nombre: u.nombre, email: u.email, rol: u.rol, pais: u.pais } });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

app.post('/api/auth/recuperar', async (req, res) => {
  try {
    const { email, codigo, password } = req.body;
    if (!cadena(email, 254) || !cadena(codigo, 32) || typeof password !== 'string') return res.status(400).json({ error: 'Faltan campos' });
    const correo = String(email).trim().toLowerCase();
    const errPw = errorPassword(password, correo);
    if (errPw) return res.status(400).json({ error: errPw });
    if (!limitar('rec-ip:' + req.ip, 20) || !limitar('rec:' + correo)) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
    const r = await pool.query('SELECT id, recuperacion FROM usuarios WHERE email = $1', [correo]);
    const u = r.rows[0];
    if (!u || !u.recuperacion || !(await bcrypt.compare(limpiarCodigo(codigo), u.recuperacion))) {
      return res.status(400).json({ error: 'Correo o código de recuperación incorrecto' });
    }
    const nuevo = nuevoRecuperacion();
    await pool.query('UPDATE usuarios SET password = $1, recuperacion = $2, sesion_version = sesion_version + 1 WHERE id = $3',
      [await bcrypt.hash(String(password), 12), await bcrypt.hash(nuevo, 12), u.id]);
    res.json({ mensaje: 'Contraseña actualizada', codigoRecuperacion: nuevo });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// Restablecer por correo (Brevo): envía un código de 6 dígitos que caduca en 15 min.
const MIN_CODIGO = 15;
app.post('/api/auth/olvide', async (req, res) => {
  const generica = { mensaje: 'Si el correo está registrado, te enviamos un código.' };
  try {
    const correo = String(req.body.email || '').trim().toLowerCase();
    if (!EMAIL_RE.test(correo)) return res.status(400).json({ error: 'Correo inválido' });
    if (!limitar('olvide:' + correo, 3) || !limitar('olvide-ip:' + req.ip, 10)) {
      return res.status(429).json({ error: 'Demasiadas solicitudes. Espera 15 minutos.' });
    }
    const r = await pool.query('SELECT id, nombre, email FROM usuarios WHERE email = $1', [correo]);
    const u = r.rows[0];
    if (u) {
      const codigo = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      await pool.query("UPDATE usuarios SET reset_codigo = $1, reset_expira = NOW() + ($2 || ' minutes')::interval WHERE id = $3",
        [await bcrypt.hash(codigo, 12), String(MIN_CODIGO), u.id]);
      await correoCodigo(u, codigo, MIN_CODIGO);
    }
    res.json(generica); // misma respuesta exista o no el correo
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

app.post('/api/auth/restablecer', async (req, res) => {
  try {
    const { email, codigo, password } = req.body;
    if (!cadena(email, 254) || !cadena(codigo, 32) || typeof password !== 'string') return res.status(400).json({ error: 'Faltan campos' });
    const correo = String(email).trim().toLowerCase();
    const errPw = errorPassword(password, correo);
    if (errPw) return res.status(400).json({ error: errPw });
    if (!limitar('reset-ip:' + req.ip, 20) || !limitar('reset:' + correo)) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
    const r = await pool.query('SELECT id, nombre, email, reset_codigo, reset_expira FROM usuarios WHERE email = $1', [correo]);
    const u = r.rows[0];
    const vigente = u && u.reset_codigo && u.reset_expira && new Date(u.reset_expira) > new Date();
    if (!vigente || !(await bcrypt.compare(String(codigo).replace(/\D/g, ''), u.reset_codigo))) {
      return res.status(400).json({ error: 'Código incorrecto o vencido' });
    }
    await pool.query('UPDATE usuarios SET password = $1, reset_codigo = NULL, reset_expira = NULL, sesion_version = sesion_version + 1 WHERE id = $2',
      [await bcrypt.hash(String(password), 12), u.id]);
    correoPasswordCambiada(u);
    res.json({ mensaje: 'Contraseña actualizada' });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

app.post('/api/auth/cambiar-password', autenticar, async (req, res) => {
  try {
    const { actual, nueva } = req.body;
    if (!actual || !nueva) return res.status(400).json({ error: 'Faltan campos' });
    const errPw = errorPassword(nueva, req.usuario.email);
    if (errPw) return res.status(400).json({ error: errPw });
    if (!limitar('pw:' + req.usuario.id)) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
    const r = await pool.query('SELECT password FROM usuarios WHERE id = $1', [req.usuario.id]);
    if (!r.rows[0] || !(await bcrypt.compare(String(actual), r.rows[0].password))) {
      return res.status(400).json({ error: 'La contraseña actual no es correcta' });
    }
    const act = await pool.query(
      'UPDATE usuarios SET password = $1, sesion_version = sesion_version + 1 WHERE id = $2 RETURNING id, nombre, email, rol, sesion_version',
      [await bcrypt.hash(String(nueva), 12), req.usuario.id]);
    await registrar(req.usuario.id, 'password_cambiada', req);
    correoPasswordCambiada({ email: req.usuario.email, nombre: act.rows[0].nombre });
    // Cierra las demás sesiones; esta sigue abierta con un token nuevo.
    res.json({ mensaje: 'Contraseña actualizada', token: firmar(act.rows[0]) });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

app.post('/api/auth/nuevo-codigo-recuperacion', autenticar, async (req, res) => {
  try {
    const { password } = req.body;
    if (!password) return res.status(400).json({ error: 'Escribe tu contraseña actual' });
    if (!limitar('pw:' + req.usuario.id)) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
    const r = await pool.query('SELECT password FROM usuarios WHERE id = $1', [req.usuario.id]);
    if (!r.rows[0] || !(await bcrypt.compare(String(password), r.rows[0].password))) {
      return res.status(400).json({ error: 'La contraseña actual no es correcta' });
    }
    const nuevo = nuevoRecuperacion();
    await pool.query('UPDATE usuarios SET recuperacion = $1 WHERE id = $2', [await bcrypt.hash(nuevo, 12), req.usuario.id]);
    res.json({ codigoRecuperacion: nuevo });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// ---------- VINCULACIÓN ----------
const ALFABETO = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const nuevoCodigo = () => Array.from({ length: 6 }, () => ALFABETO[crypto.randomInt(ALFABETO.length)]).join('');

app.post('/api/vincular/generar-codigo', autenticar, soloPadres, async (req, res) => {
  try {
    const id = req.usuario.id;
    let codigo = (await pool.query('SELECT codigo FROM usuarios WHERE id = $1', [id])).rows[0]?.codigo;
    for (let i = 0; i < 6 && !codigo; i++) {
      try {
        const u = await pool.query('UPDATE usuarios SET codigo = $1 WHERE id = $2 AND codigo IS NULL RETURNING codigo', [nuevoCodigo(), id]);
        codigo = u.rows[0]?.codigo || (await pool.query('SELECT codigo FROM usuarios WHERE id = $1', [id])).rows[0]?.codigo;
      } catch (e) { if (e.code !== '23505') throw e; }
    }
    if (!codigo) return res.status(500).json({ error: 'No se pudo generar el código' });
    res.json({ codigo });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al generar el código' }); }
});

app.post('/api/vincular/aceptar', autenticar, soloHijos, async (req, res) => {
  try {
    if (!limitar('vincular:' + req.usuario.id, 10)) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
    const entrada = String(req.body.codigoPadre || '').trim();
    if (!entrada) return res.status(400).json({ error: 'Código requerido' });
    // Acepta el código corto o (compatibilidad) el UUID del padre.
    const p = await pool.query(
      "SELECT id, nombre FROM usuarios WHERE rol = 'padre' AND (codigo = $1 OR ($2::text ~* '^[0-9a-f-]{36}$' AND id::text = lower($2)))",
      [entrada.toUpperCase(), entrada]
    );
    if (p.rows.length === 0) return res.status(404).json({ error: 'Código inválido' });
    await pool.query(
      'INSERT INTO vinculaciones (padre_id, hijo_id) VALUES ($1,$2) ON CONFLICT (padre_id, hijo_id) DO UPDATE SET activo = TRUE, creado_en = NOW()',
      [p.rows[0].id, req.usuario.id]
    );
    res.json({ mensaje: 'Vinculado', padreId: p.rows[0].id, padreNombre: p.rows[0].nombre });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al vincular' }); }
});

app.get('/api/vinculo/estado', autenticar, soloHijos, async (req, res) => {
  try {
    const r = await pool.query(
      'SELECT u.id, u.nombre FROM vinculaciones v JOIN usuarios u ON u.id = v.padre_id WHERE v.hijo_id = $1 AND v.activo = TRUE',
      [req.usuario.id]
    );
    res.json({ padres: r.rows });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al consultar vínculo' }); }
});

app.get('/api/hijos', autenticar, soloPadres, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT u.id, u.nombre, u.email, d.ultima_lat, d.ultima_lng, d.ultima_actualizacion, d.precision_metros
       FROM vinculaciones v
       JOIN usuarios u ON u.id = v.hijo_id
       LEFT JOIN LATERAL (
         SELECT * FROM dispositivos d WHERE d.usuario_id = u.id ORDER BY d.ultima_actualizacion DESC NULLS LAST LIMIT 1
       ) d ON TRUE
       WHERE v.padre_id = $1 AND v.activo = TRUE`,
      [req.usuario.id]
    );
    res.json({ hijos: r.rows });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al obtener hijos' }); }
});

// ---------- UBICACIÓN ----------
app.post('/api/ubicacion', autenticar, soloHijos, async (req, res) => {
  try {
    const { lat, lng, precision } = req.body;
    if (numeroEn(lat, -90, 90) === null || numeroEn(lng, -180, 180) === null) return res.status(400).json({ error: 'Coordenadas requeridas' });
    const prec = numeroEn(precision, 0, 100000) === null ? null : Math.round(precision); // la columna es INTEGER
    const upd = await pool.query(
      'UPDATE dispositivos SET ultima_lat=$2, ultima_lng=$3, ultima_actualizacion=NOW(), precision_metros=$4 WHERE usuario_id=$1',
      [req.usuario.id, lat, lng, prec]
    );
    if (upd.rowCount === 0) {
      await pool.query(
        'INSERT INTO dispositivos (usuario_id, ultima_lat, ultima_lng, ultima_actualizacion, precision_metros) VALUES ($1,$2,$3,NOW(),$4)',
        [req.usuario.id, lat, lng, prec]
      );
    }
    res.json({ mensaje: 'Guardado', lat, lng, fecha: new Date() });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al guardar ubicación' }); }
});

app.get('/api/ubicacion/:hijoId', autenticar, soloPadres, async (req, res) => {
  try {
    const { hijoId } = req.params;
    if (!UUID_RE.test(hijoId)) return res.status(400).json({ error: 'Id inválido' });
    const v = await pool.query('SELECT id FROM vinculaciones WHERE padre_id=$1 AND hijo_id=$2 AND activo=TRUE', [req.usuario.id, hijoId]);
    if (v.rows.length === 0) return res.status(403).json({ error: 'Sin permiso' });
    const r = await pool.query(
      `SELECT u.id, u.nombre, d.ultima_lat, d.ultima_lng, d.ultima_actualizacion, d.precision_metros
       FROM usuarios u LEFT JOIN dispositivos d ON d.usuario_id = u.id WHERE u.id = $1
       ORDER BY d.ultima_actualizacion DESC NULLS LAST LIMIT 1`,
      [hijoId]
    );
    if (r.rows.length === 0) return res.status(404).json({ error: 'No encontrado' });
    res.json(r.rows[0]);
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al consultar ubicación' }); }
});

// ---------- BIENESTAR ----------
async function avisarPadres(hijoId, alerta) {
  // Para riesgo medio no se reenvía si ya hubo un aviso en la última hora (evita spam).
  if (alerta.riesgo !== 'alto') {
    const reciente = await pool.query(
      `SELECT 1 FROM alertas_ia WHERE hijo_id=$1 AND notificada=TRUE
       AND creado_en > NOW() - INTERVAL '60 minutes' LIMIT 1`, [hijoId]);
    if (reciente.rows.length) return 0;
  }
  const padres = await pool.query(
    `SELECT p.email, p.nombre, p.pais, h.nombre AS hijo_nombre
     FROM vinculaciones v
     JOIN usuarios p ON p.id = v.padre_id
     JOIN usuarios h ON h.id = v.hijo_id
     WHERE v.hijo_id = $1 AND v.activo = TRUE`, [hijoId]);

  const extracto = alerta.texto.length > 300 ? alerta.texto.slice(0, 300) + '…' : alerta.texto;
  let enviados = 0;
  for (const p of padres.rows) {
    if (await correoAlertaPadres(p, p.hijo_nombre, { ...alerta, extracto })) enviados++;
  }
  if (enviados > 0) await pool.query('UPDATE alertas_ia SET notificada=TRUE WHERE id=$1', [alerta.id]);
  return enviados;
}

app.post('/api/ia/analizar', autenticar, soloHijos, async (req, res) => {
  try {
    const { texto } = req.body;
    if (typeof texto !== 'string' || !texto.trim()) return res.status(400).json({ error: 'Texto requerido' });

    const { riesgo, categoria, palabras } = analizarTexto(texto);
    let avisado = false;

    if (riesgo !== 'bajo') {
      const ins = await pool.query(
        `INSERT INTO alertas_ia (hijo_id, texto, riesgo, categoria, palabras_detectadas)
         VALUES ($1,$2,$3,$4,$5) RETURNING id`,
        [req.usuario.id, String(texto).slice(0, 2000), riesgo, categoria, palabras]);
      const enviados = await avisarPadres(req.usuario.id, {
        id: ins.rows[0].id, riesgo, categoria, texto: String(texto).slice(0, 2000),
      });
      avisado = enviados > 0;
    }
    // Los textos de riesgo bajo no se guardan, como dice la app.
    res.json({ riesgo, categoria, avisado });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al analizar' }); }
});

app.get('/api/ia/alertas', autenticar, soloPadres, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT a.id, a.texto, a.riesgo, a.categoria, a.palabras_detectadas, a.creado_en, u.nombre AS hijo_nombre
       FROM alertas_ia a
       JOIN usuarios u ON u.id = a.hijo_id
       JOIN vinculaciones v ON v.hijo_id = a.hijo_id
       WHERE v.padre_id = $1 AND v.activo = TRUE
       ORDER BY a.creado_en DESC LIMIT 100`,
      [req.usuario.id]
    );
    res.json({ alertas: r.rows });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al obtener alertas' }); }
});

// ---------- USO DE APPS (solo minutos por app; nunca contenido ni URLs) ----------
const PAQUETE_RE = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/;
const DIA_RE = /^\d{4}-\d{2}-\d{2}$/;
const diaUTC = (restarDias = 0) => new Date(Date.now() - restarDias * 86400000).toISOString().slice(0, 10);

// El hijo envía los minutos de hoy por app. Reemplaza lo que ya estaba para ese día.
app.post('/api/uso', autenticar, soloHijos, async (req, res) => {
  try {
    const { dia, apps } = req.body;
    if (typeof dia !== 'string' || !DIA_RE.test(dia)) return res.status(400).json({ error: 'Día inválido' });
    // Solo días recientes: de hace 2 días a mañana (por diferencias de zona horaria).
    if (dia < diaUTC(2) || dia > diaUTC(-1)) return res.status(400).json({ error: 'Día fuera de rango' });
    if (!Array.isArray(apps) || apps.length > 200) return res.status(400).json({ error: 'Lista de apps inválida' });

    // Un registro por paquete: ON CONFLICT no puede tocar dos veces la misma fila.
    const mapa = new Map();
    for (const a of apps) {
      const paquete = String(a?.paquete || '');
      const minutos = Number(a?.minutos);
      if (paquete.length > 200 || !PAQUETE_RE.test(paquete)) continue;
      if (!Number.isInteger(minutos) || minutos < 0 || minutos > 1440) continue;
      mapa.set(paquete, { paquete, nombre: String(a.nombre || paquete).slice(0, 100), minutos });
    }
    const filas = [...mapa.values()];

    if (filas.length) {
      await pool.query(
        `INSERT INTO uso_apps_diario (hijo_id, dia, paquete, nombre, minutos, actualizado_en)
         SELECT $1::uuid, $2::date, t.paquete, t.nombre, t.minutos, NOW()
         FROM unnest($3::text[], $4::text[], $5::int[]) AS t(paquete, nombre, minutos)
         ON CONFLICT (hijo_id, dia, paquete)
         DO UPDATE SET nombre = EXCLUDED.nombre, minutos = EXCLUDED.minutos, actualizado_en = NOW()`,
        [req.usuario.id, dia, filas.map((f) => f.paquete), filas.map((f) => f.nombre), filas.map((f) => f.minutos)]
      );
    }
    // Minimización: se borra lo que tenga más de 30 días.
    await pool.query('DELETE FROM uso_apps_diario WHERE hijo_id = $1 AND dia < ($2::date - 30)', [req.usuario.id, dia]);
    res.json({ mensaje: 'Guardado', apps: filas.length });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al guardar uso' }); }
});

// Los papás vinculados consultan el uso de sus hijos de los últimos N días (1 a 30).
app.get('/api/uso/:hijoId', autenticar, soloPadres, async (req, res) => {
  try {
    const { hijoId } = req.params;
    if (!UUID_RE.test(hijoId)) return res.status(400).json({ error: 'Id inválido' });
    const v = await pool.query('SELECT id FROM vinculaciones WHERE padre_id=$1 AND hijo_id=$2 AND activo=TRUE', [req.usuario.id, hijoId]);
    if (v.rows.length === 0) return res.status(403).json({ error: 'Sin permiso' });

    // "dias" = desde hace N días. Con 1 ya entra ayer en UTC, porque el día local del hijo puede ir atrasado.
    const dias = Math.min(Math.max(parseInt(req.query.dias, 10) || 6, 1), 30);
    const r = await pool.query(
      `SELECT to_char(dia, 'YYYY-MM-DD') AS dia, paquete, nombre, minutos
       FROM uso_apps_diario
       WHERE hijo_id = $1 AND dia >= $2::date
       ORDER BY dia DESC, minutos DESC`,
      [hijoId, diaUTC(dias)]
    );

    const porDia = new Map();
    for (const f of r.rows) {
      if (!porDia.has(f.dia)) porDia.set(f.dia, { dia: f.dia, total_minutos: 0, apps: [] });
      const d = porDia.get(f.dia);
      d.total_minutos += f.minutos;
      d.apps.push({ paquete: f.paquete, nombre: f.nombre, minutos: f.minutos });
    }
    const ult = await pool.query('SELECT MAX(actualizado_en) AS ultima FROM uso_apps_diario WHERE hijo_id = $1', [hijoId]);
    res.json({ dias: [...porDia.values()], ultima_sincronizacion: ult.rows[0]?.ultima ?? null });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al consultar uso' }); }
});

app.get('/api/salud', (req, res) => res.json({ status: 'ok', hora: new Date() }));
// ---------- AVISOS A PAPÁS ----------
// El hijo avisa al cerrar sesión. Se guarda un aviso por cada papá vinculado y se envía un correo.
app.post('/api/avisos/salida', autenticar, soloHijos, async (req, res) => {
  try {
    if (!limitar('salida:' + req.usuario.id, 5, 60 * 60 * 1000)) return res.json({ ok: true });
    const padres = await pool.query(
      `SELECT v.padre_id, p.email, p.nombre, h.nombre AS hijo_nombre
       FROM vinculaciones v
       JOIN usuarios p ON p.id = v.padre_id
       JOIN usuarios h ON h.id = v.hijo_id
       WHERE v.hijo_id = $1 AND v.activo = TRUE`,
      [req.usuario.id]
    );
    for (const p of padres.rows) {
      await pool.query('INSERT INTO avisos_padres (padre_id, hijo_id, tipo) VALUES ($1, $2, $3)', [p.padre_id, req.usuario.id, 'salida']);
      correoSalidaHijo(p, p.hijo_nombre); // sin await: el correo no retrasa la salida
    }
    res.json({ ok: true, avisados: padres.rows.length });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al avisar' }); }
});

// Avisos de los hijos vinculados (solo vinculaciones activas).
app.get('/api/avisos', autenticar, soloPadres, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT a.id, a.tipo, a.visto, a.creado_en, u.nombre AS hijo_nombre
       FROM avisos_padres a
       JOIN usuarios u ON u.id = a.hijo_id
       JOIN vinculaciones v ON v.padre_id = a.padre_id AND v.hijo_id = a.hijo_id AND v.activo = TRUE
       WHERE a.padre_id = $1
       ORDER BY a.creado_en DESC LIMIT 50`,
      [req.usuario.id]
    );
    res.json({ avisos: r.rows });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al obtener avisos' }); }
});

// El papá marca sus avisos como vistos al abrir la pestaña Alertas.
app.post('/api/avisos/marcar-vistos', autenticar, soloPadres, async (req, res) => {
  try {
    await pool.query('UPDATE avisos_padres SET visto = TRUE WHERE padre_id = $1 AND visto = FALSE', [req.usuario.id]);
    res.json({ ok: true });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// ---------- LOOPI (chat con IA para hijos) ----------
// No se guardan conversaciones. Si hay señales de riesgo: se avisa a los papás (igual que el diario)
// y se responde con un mensaje fijo y la línea de crisis, sin pasar por la IA.
// Si un modelo se retira (404/410), se prueba el siguiente. LOOPI_MODELO tiene prioridad.
const LOOPI_MODELOS = [...new Set([process.env.LOOPI_MODELO, 'nvidia/nemotron-3-ultra-550b-a55b', 'nvidia/nemotron-3.5-lightning-30b-a3b'].filter(Boolean))];
const NVIDIA_URL = process.env.NVIDIA_BASE_URL || 'https://integrate.api.nvidia.com/v1';
const SISTEMA_LOOPI = `Eres Loopi, el asistente de la app Lazzo para niños y adolescentes. Hablas en español sencillo y cálido, con frases cortas.
Reglas:
- Eres una IA. Si te preguntan, di que eres un asistente de Lazzo, no una persona. No finjas tener sentimientos ni digas que quieres a alguien.
- No eres amigo ni pareja. Anima al niño a hablar con adultos de confianza: familia, maestros u otros adultos.
- Si te preguntan quién es el dueño, creador o responsable de Lazzo, responde que Lazzo es de Matheo Calderon Gonzalez. No inventes más datos sobre él.
- Puedes hablar de escuela, pasatiempos, juegos, cómo se siente hoy y dudas sobre la app Lazzo.
- No hables de sexo, drogas, alcohol, armas, violencia, dietas extremas ni de cómo hacerse daño. Si preguntan, di amablemente que eso no lo puedes ayudar y sugiere hablar con un adulto de confianza.
- Si el niño habla de tristeza, miedo, enojo fuerte o de hacerse daño, responde con empatía, anímalo a contárselo a un adulto y recuerda que puede llamar a la línea de crisis de su país.
- Respuestas breves: como máximo tres frases.
- No pidas datos personales como dirección, teléfono, escuela exacta o fotos.
- Nunca pidas que guarde secretos ni que no le cuente a sus papás.`;
const BLOQUEADAS_LOOPI = /(sexo|sexual|porn|droga|cocaína|marihuana|alcohol|arma|pistola|cuchillo|suicid|autolesi|cortarte|dieta extrema|ayun)/i;
const RESPUESTA_NO_LOOPI = 'Eso no lo puedo ayudarte a resolver. Platícalo con un adulto de confianza, como tu mamá, tu papá o un maestro.';
const RESPUESTA_RIESGO_LOOPI = 'Gracias por contarme. Lo que sientes importa y no tienes que cargarlo solo o sola. Habla hoy mismo con un adulto de confianza. Si estás en peligro, llama a emergencias. También puedes llamar a la línea de crisis de tu país.';

app.post('/api/loopi/mensaje', autenticar, soloHijos, async (req, res) => {
  try {
    const mensaje = req.body?.mensaje;
    if (typeof mensaje !== 'string' || !mensaje.trim() || mensaje.length > 500) return res.status(400).json({ error: 'Mensaje inválido' });
    if (!process.env.NVIDIA_API_KEY) return res.status(503).json({ error: 'Loopi no está disponible por ahora' });
    if (!limitar('loopi:' + req.usuario.id, 30, 24 * 60 * 60 * 1000)) return res.status(429).json({ error: 'Ya hablaste mucho con Loopi por hoy. Vuelve mañana.' });

    const { riesgo, categoria, palabras } = analizarTexto(mensaje);
    if (riesgo !== 'bajo') {
      const ins = await pool.query(
        'INSERT INTO alertas_ia (hijo_id, texto, riesgo, categoria, palabras_detectadas) VALUES ($1,$2,$3,$4,$5) RETURNING id',
        [req.usuario.id, mensaje.slice(0, 2000), riesgo, categoria, palabras]);
      await avisarPadres(req.usuario.id, { id: ins.rows[0].id, riesgo, categoria, texto: mensaje.slice(0, 2000) });
      return res.json({ respuesta: RESPUESTA_RIESGO_LOOPI, crisis: true });
    }

    // Historial de esta sesión (lo manda la app). Debe alternar user/assistant y empezar y terminar bien.
    const limpios = [];
    for (const m of Array.isArray(req.body?.historial) ? req.body.historial : []) {
      if (!m || typeof m.content !== 'string') continue;
      const rol = m.role === 'user' || m.role === 'assistant' ? m.role : null;
      if (!rol) continue;
      if (limpios.length === 0 ? rol !== 'user' : limpios[limpios.length - 1].role === rol) continue;
      limpios.push({ role: rol, content: m.content.slice(0, 500) });
    }
    let base = limpios.slice(-10);
    while (base.length && base[0].role !== 'user') base = base.slice(1);
    while (base.length && base[base.length - 1].role !== 'assistant') base = base.slice(0, -1);
    const mensajes = [...base, { role: 'user', content: mensaje }];

    let data = null;
    for (const modelo of LOOPI_MODELOS) {
      const r = await fetch(`${NVIDIA_URL}/chat/completions`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${process.env.NVIDIA_API_KEY}`, 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ model: modelo, max_tokens: 250, temperature: 0.5, messages: [{ role: 'system', content: SISTEMA_LOOPI }, ...mensajes] }),
        signal: AbortSignal.timeout(30000),
      });
      if (r.ok) { data = await r.json(); if (String(data.choices?.[0]?.message?.content || '').trim()) break; console.error('[loopi] respuesta vacía con el modelo', modelo); data = null; continue; }
      console.error('[loopi] NVIDIA respondió', r.status, 'con el modelo', modelo, (await r.text().catch(() => '')).slice(0, 300));
      if (r.status !== 404 && r.status !== 410) break; // solo se cambia de modelo si fue retirado
    }
    if (!data) return res.status(503).json({ error: 'Loopi no está disponible por ahora' });
    let respuesta = String(data.choices?.[0]?.message?.content || '').trim().slice(0, 600);
    // Filtro de salida: si la IA menciona un tema prohibido, se cambia por una respuesta fija.
    if (!respuesta || BLOQUEADAS_LOOPI.test(respuesta)) respuesta = RESPUESTA_NO_LOOPI;
    res.json({ respuesta, crisis: false });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// ---------- BÚSQUEDAS (servicio de accesibilidad de Android, lo activa el hijo/a) ----------
// Llega el texto de cada búsqueda. Solo si indica riesgo se guarda y se avisa a los papás; las demás se descartan.
app.post('/api/busquedas', autenticar, soloHijos, async (req, res) => {
  try {
    const consulta = req.body?.consulta;
    if (typeof consulta !== 'string' || !consulta.trim() || consulta.length > 200) return res.status(400).json({ error: 'Texto requerido' });
    if (!limitar('busq:' + req.usuario.id, 400, 24 * 60 * 60 * 1000)) return res.json({ ok: true });
    const { riesgo, categoria, palabras } = analizarTexto(consulta);
    if (riesgo !== 'bajo') {
      const texto = ('Búsqueda en internet: ' + consulta.trim()).slice(0, 2000);
      const ins = await pool.query(
        'INSERT INTO alertas_ia (hijo_id, texto, riesgo, categoria, palabras_detectadas) VALUES ($1,$2,$3,$4,$5) RETURNING id',
        [req.usuario.id, texto, riesgo, categoria, palabras]);
      await avisarPadres(req.usuario.id, { id: ins.rows[0].id, riesgo, categoria, texto, origen: 'busqueda' });
    }
    res.json({ ok: true });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// El teléfono dice si la protección está activa. Si pasa de activa a apagada, se avisa a los papás.
app.post('/api/busquedas/estado', autenticar, soloHijos, async (req, res) => {
  try {
    const activo = req.body?.activo === true;
    if (!limitar('bq-estado:' + req.usuario.id, 30, 60 * 60 * 1000)) return res.json({ ok: true });
    const previo = await pool.query('SELECT activo FROM busqueda_estado WHERE hijo_id = $1', [req.usuario.id]);
    await pool.query(
      `INSERT INTO busqueda_estado (hijo_id, activo, actualizado_en) VALUES ($1, $2, NOW())
       ON CONFLICT (hijo_id) DO UPDATE SET activo = $2, actualizado_en = NOW()`, [req.usuario.id, activo]);
    if (previo.rows[0]?.activo === true && !activo) {
      const padres = await pool.query(
        `SELECT v.padre_id, p.email, p.nombre, h.nombre AS hijo_nombre
         FROM vinculaciones v
         JOIN usuarios p ON p.id = v.padre_id
         JOIN usuarios h ON h.id = v.hijo_id
         WHERE v.hijo_id = $1 AND v.activo = TRUE`, [req.usuario.id]);
      for (const p of padres.rows) {
        await pool.query('INSERT INTO avisos_padres (padre_id, hijo_id, tipo) VALUES ($1, $2, $3)', [p.padre_id, req.usuario.id, 'busqueda_off']);
        correoBusquedaApagada(p, p.hijo_nombre); // sin await
      }
    }
    res.json({ ok: true });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// Estado de la protección de cada hijo vinculado (activa / apagada / nunca activada) y última señal.
app.get('/api/busquedas/estado', autenticar, soloPadres, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT u.id, u.nombre AS hijo_nombre, e.activo, e.actualizado_en
       FROM vinculaciones v
       JOIN usuarios u ON u.id = v.hijo_id
       LEFT JOIN busqueda_estado e ON e.hijo_id = v.hijo_id
       WHERE v.padre_id = $1 AND v.activo = TRUE
       ORDER BY u.nombre`, [req.usuario.id]);
    res.json({ hijos: r.rows });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// 404 y errores siempre en JSON genérico: nunca se devuelven trazas ni HTML de Express.
app.use((req, res) => res.status(404).json({ error: 'No encontrado' }));
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'JSON inválido' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Solicitud demasiado grande' });
  console.error(err);
  res.status(500).json({ error: 'Error interno' });
});
prepararBD().finally(() => app.listen(PORT, () => console.log(`Servidor en puerto ${PORT}`)));
