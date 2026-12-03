require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = process.env.PORT || 10000;

app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

function autenticar(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ error: 'Token requerido' });
  const token = authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token inválido' });
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.usuario = decoded;
    next();
  } catch { return res.status(403).json({ error: 'Token expirado o inválido' }); }
}
function soloPadres(req, res, next) {
  if (req.usuario.rol !== 'padre') return res.status(403).json({ error: 'Solo padres' });
  next();
}
function soloHijos(req, res, next) {
  if (req.usuario.rol !== 'hijo') return res.status(403).json({ error: 'Solo hijos' });
  next();
}

// REGISTRO
app.post('/api/auth/register', async (req, res) => {
  try {
    const { nombre, email, password, rol } = req.body;
    if (!nombre || !email || !password || !rol) return res.status(400).json({ error: 'Faltan campos' });
    if (!['padre', 'hijo'].includes(rol)) return res.status(400).json({ error: 'Rol invalido' });
    const existe = await pool.query('SELECT id FROM usuarios WHERE email = $1', [email]);
    if (existe.rows.length > 0) return res.status(409).json({ error: 'Correo ya registrado' });
    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query('INSERT INTO usuarios (nombre, email, password, rol) VALUES ($1, $2, $3, $4) RETURNING id, nombre, email, rol', [nombre, email, hash, rol]);
    const usuario = result.rows[0];
    const token = jwt.sign({ id: usuario.id, email: usuario.email, rol: usuario.rol }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, usuario });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// LOGIN
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const result = await pool.query('SELECT * FROM usuarios WHERE email = $1', [email]);
    if (result.rows.length === 0) return res.status(401).json({ error: 'Credenciales incorrectas' });
    const usuario = result.rows[0];
    const valido = await bcrypt.compare(password, usuario.password);
    if (!valido) return res.status(401).json({ error: 'Credenciales incorrectas' });
    const token = jwt.sign({ id: usuario.id, email: usuario.email, rol: usuario.rol }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, usuario: { id: usuario.id, nombre: usuario.nombre, email: usuario.email, rol: usuario.rol } });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error interno' }); }
});

// VINCULACION
app.post('/api/vincular/generar-codigo', autenticar, soloPadres, async (req, res) => {
  res.json({ codigo: req.usuario.id });
});
app.post('/api/vincular/aceptar', autenticar, soloHijos, async (req, res) => {
  try {
    const { codigoPadre } = req.body;
    const hijoId = req.usuario.id;
    const padreResult = await pool.query('SELECT id FROM usuarios WHERE id = $1 AND rol = $2', [codigoPadre, 'padre']);
    if (padreResult.rows.length === 0) return res.status(404).json({ error: 'Codigo invalido' });
    await pool.query(`INSERT INTO vinculaciones (padre_id, hijo_id) VALUES ($1, $2) ON CONFLICT (padre_id, hijo_id) DO UPDATE SET activo = TRUE, creado_en = NOW()`, [padreResult.rows[0].id, hijoId]);
    res.json({ mensaje: 'Vinculado', padreId: padreResult.rows[0].id });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al vincular' }); }
});

// HIJOS DEL PADRE
app.get('/api/hijos', autenticar, soloPadres, async (req, res) => {
  try {
    const result = await pool.query(`SELECT u.id, u.nombre, u.email, d.ultima_lat, d.ultima_lng, d.ultima_actualizacion, d.precision_metros FROM vinculaciones v JOIN usuarios u ON u.id = v.hijo_id LEFT JOIN dispositivos d ON d.usuario_id = u.id WHERE v.padre_id = $1 AND v.activo = TRUE`, [req.usuario.id]);
    res.json({ hijos: result.rows });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al obtener hijos' }); }
});

// UBICACION
app.post('/api/ubicacion', autenticar, soloHijos, async (req, res) => {
  try {
    const { lat, lng, precision } = req.body;
    const usuarioId = req.usuario.id;
    if (lat == null || lng == null) return res.status(400).json({ error: 'Coordenadas requeridas' });
    await pool.query(`INSERT INTO dispositivos (usuario_id, ultima_lat, ultima_lng, ultima_actualizacion, precision_metros) VALUES ($1, $2, $3, NOW(), $4) ON CONFLICT (usuario_id) DO UPDATE SET ultima_lat = EXCLUDED.ultima_lat, ultima_lng = EXCLUDED.ultima_lng, ultima_actualizacion = EXCLUDED.ultima_actualizacion, precision_metros = EXCLUDED.precision_metros`, [usuarioId, lat, lng, precision || null]);
    res.json({ mensaje: 'Guardado', lat, lng, fecha: new Date() });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al guardar ubicacion' }); }
});
app.get('/api/ubicacion/:hijoId', autenticar, soloPadres, async (req, res) => {
  try {
    const { hijoId } = req.params;
    const vinculo = await pool.query('SELECT id FROM vinculaciones WHERE padre_id = $1 AND hijo_id = $2 AND activo = TRUE', [req.usuario.id, hijoId]);
    if (vinculo.rows.length === 0) return res.status(403).json({ error: 'Sin permiso' });
    const result = await pool.query(`SELECT u.id, u.nombre, d.ultima_lat, d.ultima_lng, d.ultima_actualizacion, d.precision_metros FROM usuarios u LEFT JOIN dispositivos d ON d.usuario_id = u.id WHERE u.id = $1`, [hijoId]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'No encontrado' });
    res.json(result.rows[0]);
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error al consultar ubicacion' }); }
});

// IA: HIJO ENVIA TEXTO
app.post('/api/ia/analizar', autenticar, soloHijos, async (req, res) => {
  try {
    const { texto } = req.body;
    const hijoId = req.usuario.id;
    if (!texto) return res.status(400).json({ error: 'Texto requerido' });
    const textoLower = texto.toLowerCase();
    const alto = ['suicidio', 'matarme', 'quitarme la vida', 'no quiero vivir', 'terminar con todo'];
    const medio = ['depresion', 'deprimido', 'tristeza profunda', 'vacio', 'sin esperanza', 'ansiedad', 'ataque de panico'];
    let riesgo = 'bajo';
    const detectadas = [];
    for (const p of alto) { if (textoLower.includes(p)) { detectadas.push(p); riesgo = 'alto'; } }
    if (riesgo !== 'alto') {
      for (const p of medio) { if (textoLower.includes(p)) { detectadas.push(p); riesgo = 'medio'; } }
    }
    if (riesgo !== 'bajo') {
      await pool.query(`INSERT INTO alertas_ia (hijo_id, texto, riesgo, palabras_detectadas) VALUES ($1, $2, $3, $4)`, [hijoId, texto, riesgo, detectadas]);
    }
    res.json({ riesgo, palabras: detectadas });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error IA' }); }
});

// IA: PADRE VE ALERTAS
app.get('/api/ia/alertas', autenticar, soloPadres, async (req, res) => {
  try {
    const result = await pool.query(`SELECT a.id, a.texto, a.riesgo, a.palabras_detectadas, a.creado_en, u.nombre as hijo_nombre FROM alertas_ia a JOIN usuarios u ON u.id = a.hijo_id JOIN vinculaciones v ON v.hijo_id = a.hijo_id WHERE v.padre_id = $1 AND v.activo = TRUE ORDER BY a.creado_en DESC`, [req.usuario.id]);
    res.json({ alertas: result.rows });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Error alertas' }); }
});

app.get('/api/salud', (req, res) => res.json({ status: 'ok', hora: new Date() }));

app.listen(PORT, () => console.log(`Servidor en puerto ${PORT}`));