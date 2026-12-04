// Envío de correos con Brevo (API transaccional v3). Usa fetch nativo de Node 18+.
const API = 'https://api.brevo.com/v3/smtp/email';
const activo = () => Boolean(process.env.BREVO_API_KEY && process.env.MAIL_FROM);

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

// Plantilla con la identidad de Lazzo.
function plantilla({ titulo, cuerpo, destacado }) {
  return `<!doctype html><html><body style="margin:0;background:#f6f4fd;font-family:Arial,Helvetica,sans-serif;color:#17132b">
<table width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:28px 14px">
<table width="480" cellpadding="0" cellspacing="0" style="max-width:480px;background:#fff;border-radius:18px;border-top:5px solid #5b1fc9;padding:28px">
<tr><td style="font-size:26px;font-weight:800;color:#5b1fc9;letter-spacing:-0.5px">Lazzo</td></tr>
<tr><td style="font-size:20px;font-weight:700;padding-top:18px">${esc(titulo)}</td></tr>
<tr><td style="font-size:15px;line-height:22px;color:#4a4566;padding-top:10px">${cuerpo}</td></tr>
${destacado ? `<tr><td align="center" style="padding:22px 0"><div style="display:inline-block;font-size:34px;font-weight:800;letter-spacing:8px;color:#5b1fc9;background:#f1ecff;border-radius:14px;padding:14px 22px">${esc(destacado)}</div></td></tr>` : ''}
<tr><td style="font-size:12px;color:#8a86a3;padding-top:18px;border-top:1px solid #eee;margin-top:18px">Tu familia, siempre cerca · Si no fuiste tú, ignora este correo.</td></tr>
</table></td></tr></table></body></html>`;
}

const correoCodigo = (u, codigo, minutos) => enviarCorreo({
  para: u.email, nombre: u.nombre, asunto: `${codigo} es tu código de Lazzo`,
  html: plantilla({ titulo: 'Restablece tu contraseña', cuerpo: `Hola ${esc(u.nombre)}, usa este código en la app para crear una contraseña nueva. Caduca en ${minutos} minutos.`, destacado: codigo }),
  texto: `Tu código de Lazzo es ${codigo}. Caduca en ${minutos} minutos.`,
});
const correoBienvenida = (u) => enviarCorreo({
  para: u.email, nombre: u.nombre, asunto: '¡Bienvenido/a a Lazzo!',
  html: plantilla({ titulo: `¡Hola ${esc(u.nombre)}!`, cuerpo: 'Tu cuenta de Lazzo está lista. Vincula a tu familia desde la app con el código de padre/madre.' }),
  texto: `Hola ${u.nombre}, tu cuenta de Lazzo está lista.`,
});
const correoPasswordCambiada = (u) => enviarCorreo({
  para: u.email, nombre: u.nombre, asunto: 'Tu contraseña de Lazzo cambió',
  html: plantilla({ titulo: 'Contraseña actualizada', cuerpo: 'Acabamos de cambiar la contraseña de tu cuenta. Si no fuiste tú, restablécela de inmediato desde la app.' }),
  texto: 'Tu contraseña de Lazzo fue actualizada. Si no fuiste tú, restablécela de inmediato.',
});

module.exports = { enviarCorreo, correoCodigo, correoBienvenida, correoPasswordCambiada, activo };
