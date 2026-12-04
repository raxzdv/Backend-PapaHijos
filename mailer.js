// Envío de correos con Brevo (API transaccional v3). Usa fetch nativo de Node 18+.
const API = 'https://api.brevo.com/v3/smtp/email';
const activo = () => Boolean(process.env.BREVO_API_KEY && process.env.MAIL_FROM);
const SOPORTE = 'lazzosoporte@gmail.com';
const { lineaDePais } = require('./lineas');

async function enviarCorreo({ para, nombre, asunto, html, texto }) {
  if (!activo()) { console.warn('[mail] Brevo no configurado (faltan BREVO_API_KEY / MAIL_FROM). No se envió:', asunto); return false; }
  try {
    const r = await fetch(API, {
      method: 'POST',
      headers: { 'api-key': process.env.BREVO_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({
        sender: { name: process.env.MAIL_FROM_NAME || 'Lazzo', email: process.env.MAIL_FROM },
        to: [{ email: para, name: nombre || para }],
        subject: asunto,
        htmlContent: html,
        textContent: texto,
      }),
    });
    if (!r.ok) { console.error('[mail] Brevo respondió', r.status, await r.text()); return false; }
    return true;
  } catch (e) { console.error('[mail] error:', e.message); return false; }
}

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

// Plantilla sobria: fondo claro, tarjeta blanca, azul marino como acento.
// `preheader` es el texto que se ve en la bandeja junto al asunto.
function plantilla({ preheader = '', titulo, cuerpo, destacado, nota }) {
  return `<!doctype html><html lang="es"><body style="margin:0;padding:0;background:#f4f5f7;font-family:Arial,Helvetica,sans-serif;color:#111827">
<div style="display:none;max-height:0;overflow:hidden;opacity:0">${esc(preheader)}</div>
<table width="100%" cellpadding="0" cellspacing="0" role="presentation" style="background:#f4f5f7"><tr><td align="center" style="padding:32px 16px">
<table width="520" cellpadding="0" cellspacing="0" role="presentation" style="max-width:520px;width:100%;background:#ffffff;border-radius:12px;border:1px solid #e5e7eb">
<tr><td style="padding:28px 32px 0 32px;font-size:18px;font-weight:700;letter-spacing:-0.2px;color:#1e3a5f">Lazzo</td></tr>
<tr><td style="padding:20px 32px 0 32px;font-size:20px;font-weight:700;color:#111827">${esc(titulo)}</td></tr>
<tr><td style="padding:12px 32px 0 32px;font-size:15px;line-height:24px;color:#374151">${cuerpo}</td></tr>
${destacado ? `<tr><td align="center" style="padding:24px 32px 4px 32px"><div style="display:inline-block;font-size:30px;font-weight:700;letter-spacing:10px;color:#1e3a5f;background:#f1f5f9;border:1px solid #e2e8f0;border-radius:10px;padding:14px 22px;font-family:'Courier New',Courier,monospace">${esc(destacado)}</div></td></tr>` : ''}
${nota ? `<tr><td style="padding:18px 32px 0 32px;font-size:13px;line-height:20px;color:#6b7280">${nota}</td></tr>` : ''}
<tr><td style="padding:24px 32px 28px 32px;font-size:12px;line-height:18px;color:#9ca3af;border-top:1px solid #f1f5f9">
Este es un mensaje automático de Lazzo. ¿Necesitas ayuda? Escríbenos a ${SOPORTE}.
</td></tr>
</table></td></tr></table></body></html>`;
}

// Código para iniciar sesión (verificación en dos pasos).
const correoCodigoLogin = (u, codigo, minutos) => enviarCorreo({
  para: u.email, nombre: u.nombre,
  asunto: 'Tu código de verificación de Lazzo',
  html: plantilla({
    preheader: `Tu código para entrar a Lazzo es ${codigo}. Caduca en ${minutos} minutos.`,
    titulo: 'Tu código de verificación',
    cuerpo: `Hola ${esc(u.nombre)}, recibimos una solicitud para iniciar sesión en tu cuenta. Escribe este código en la app para continuar:`,
    destacado: codigo,
    nota: `El código caduca en ${minutos} minutos. Nunca lo compartas con nadie, tampoco con personas que digan trabajar en Lazzo. Si no intentaste iniciar sesión, ignora este correo y cambia tu contraseña.`,
  }),
  texto: `Hola ${u.nombre}. Tu código de verificación de Lazzo es ${codigo}. Caduca en ${minutos} minutos. Nunca lo compartas. Si no intentaste iniciar sesión, ignora este correo.`,
});

// Código para restablecer la contraseña.
const correoCodigo = (u, codigo, minutos) => enviarCorreo({
  para: u.email, nombre: u.nombre,
  asunto: 'Restablece tu contraseña de Lazzo',
  html: plantilla({
    preheader: `Usa el código ${codigo} para crear una contraseña nueva.`,
    titulo: 'Restablece tu contraseña',
    cuerpo: `Hola ${esc(u.nombre)}, recibimos una solicitud para cambiar tu contraseña. Escribe este código en la app para crear una nueva:`,
    destacado: codigo,
    nota: `El código caduca en ${minutos} minutos. Si no pediste este cambio, puedes ignorar este correo: tu contraseña no cambiará.`,
  }),
  texto: `Hola ${u.nombre}. Tu código para restablecer la contraseña de Lazzo es ${codigo}. Caduca en ${minutos} minutos. Si no lo pediste, ignora este correo.`,
});

const correoBienvenida = (u) => enviarCorreo({
  para: u.email, nombre: u.nombre,
  asunto: `Bienvenido/a a Lazzo, ${u.nombre}`,
  html: plantilla({
    preheader: 'Tu cuenta de Lazzo ya está lista.',
    titulo: `Hola, ${esc(u.nombre)}`,
    cuerpo: 'Tu cuenta de Lazzo ya está lista. Para vincular a tu familia, entra a la app y usa el código de vinculación que aparece en tu pantalla de inicio.',
    nota: 'Lazzo te ayuda a estar cerca de tu familia de forma transparente: todos saben qué se comparte y qué no.',
  }),
  texto: `Hola ${u.nombre}, tu cuenta de Lazzo ya está lista. Vincula a tu familia desde la app con el código de vinculación.`,
});

const correoPasswordCambiada = (u) => enviarCorreo({
  para: u.email, nombre: u.nombre,
  asunto: 'Cambiaste tu contraseña de Lazzo',
  html: plantilla({
    preheader: 'Tu contraseña de Lazzo se actualizó.',
    titulo: 'Tu contraseña se actualizó',
    cuerpo: `Hola ${esc(u.nombre)}, acabamos de cambiar la contraseña de tu cuenta de Lazzo.`,
    nota: 'Si no fuiste tú, restablece tu contraseña de inmediato desde la app y escríbenos al correo de soporte.',
  }),
  texto: 'Tu contraseña de Lazzo se actualizó. Si no fuiste tú, restablécela de inmediato.',
});

// Línea de crisis del país del padre. Si el país no tiene una línea verificada, se indica buscarla.
const notaLinea = (pais) => {
  const l = lineaDePais(pais);
  if (!l) return 'Si hay riesgo inmediato, llama al número de emergencias de tu país o busca una línea de crisis en findahelpline.com.';
  return `Si hay riesgo inmediato, llama al ${l.emergencia ? `<b>${esc(l.emergencia)}</b> o a ` : ''}<b>${esc(l.nombre)}: ${esc(l.linea)}</b> (${esc(l.nota)}).`;
};
const textoLinea = (pais) => {
  const l = lineaDePais(pais);
  if (!l) return 'Si hay riesgo inmediato, llama al número de emergencias de tu país o busca una línea de crisis en findahelpline.com.';
  return `Si hay riesgo inmediato, llama al ${l.emergencia ? `${l.emergencia} o a ` : ''}${l.nombre}: ${l.linea}.`;
};

// Aviso a los papás cuando el hijo cierra sesión en la app.
const correoSalidaHijo = (padre, hijoNombre) => enviarCorreo({
  para: padre.email, nombre: padre.nombre,
  asunto: `Lazzo: ${hijoNombre} cerró sesión`,
  html: plantilla({
    preheader: `${hijoNombre} cerró sesión en Lazzo.`,
    titulo: `${esc(hijoNombre)} cerró sesión`,
    cuerpo: `Hola ${esc(padre.nombre)}. ${esc(hijoNombre)} cerró sesión en la app de Lazzo, así que ya no se comparte su ubicación ni su uso de apps desde ese teléfono.`,
    nota: 'Si tienes dudas, habla con tu hijo/a. El aviso también aparece en la pestaña Alertas de la app.',
  }),
  texto: `${hijoNombre} cerró sesión en Lazzo. Ya no se comparte su ubicación ni su uso de apps desde ese teléfono.`,
});

// Aviso a los papás cuando el hijo apaga la protección de búsquedas en Android.
const correoBusquedaApagada = (padre, hijoNombre) => enviarCorreo({
  para: padre.email, nombre: padre.nombre,
  asunto: `Lazzo: ${hijoNombre} apagó la protección de búsquedas`,
  html: plantilla({
    preheader: `${hijoNombre} apagó la protección de búsquedas de Lazzo.`,
    titulo: `${esc(hijoNombre)} apagó la protección de búsquedas`,
    cuerpo: `Hola ${esc(padre.nombre)}. ${esc(hijoNombre)} desactivó la protección de búsquedas de Lazzo en su teléfono, así que Lazzo ya no puede avisarte si busca algo que indique riesgo.`,
    nota: 'Puede haberlo hecho sin querer. Te recomendamos hablar con calma con tu hijo/a. El aviso también aparece en la pestaña Alertas de la app.',
  }),
  texto: `${hijoNombre} apagó la protección de búsquedas de Lazzo. Lazzo ya no puede avisarte de búsquedas de riesgo en ese teléfono. Habla con calma con él/ella.`,
});

// Aviso a padres cuando el diario detecta señales de riesgo.
const correoAlertaPadres = (padre, hijoNombre, alerta) => {
  const etiqueta = { suicidio: 'pensamientos de suicidio', autolesion: 'autolesiones',
    bullying: 'bullying', malestar: 'malestar emocional' }[alerta.categoria] || alerta.categoria;
  return enviarCorreo({
    para: padre.email, nombre: padre.nombre,
    asunto: `Lazzo: señales de bienestar en ${hijoNombre}`,
    html: plantilla({
      preheader: alerta.origen === 'busqueda' ? `Detectamos una búsqueda con señales de ${etiqueta} de ${hijoNombre}.` : `Detectamos señales de ${etiqueta} en el espacio de ${hijoNombre}.`,
      titulo: `Señales de bienestar en ${esc(hijoNombre)}`,
      cuerpo: `Hola ${esc(padre.nombre)}. ${alerta.origen === 'busqueda' ? `En una búsqueda de internet de ${esc(hijoNombre)}` : `En el espacio personal de ${esc(hijoNombre)}`} detectamos señales de <b>${esc(etiqueta)}</b>. Esto es lo que ${alerta.origen === 'busqueda' ? 'buscó' : 'escribió'}:<br><br><i>&ldquo;${esc(alerta.extracto)}&rdquo;</i>`,
      nota: `Te recomendamos hablar con calma con tu hijo/a hoy, sin juzgar. ${notaLinea(padre.pais)}`,
    }),
    texto: `Detectamos señales de ${etiqueta} en ${hijoNombre}. Escribió: "${alerta.extracto}". Habla con él/ella hoy. ${textoLinea(padre.pais)}`,
  });
};

module.exports = { enviarCorreo, correoCodigo, correoBienvenida, correoPasswordCambiada, correoAlertaPadres, correoCodigoLogin, correoSalidaHijo, correoBusquedaApagada, activo };
