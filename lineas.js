// Líneas de crisis y emergencias por país, para los correos a padres. Mantener igual que src/lineas.js.
const LINEAS = {
  MX: { nombre: 'Línea de la Vida', linea: '800 911 2000', nota: 'Gratuita, 24 horas', emergencia: '911' },
  US: { nombre: '988 Suicide & Crisis Lifeline', linea: '988', nota: 'Llama o envía texto. Marca 2 para español. 24 horas', emergencia: '911' },
  CA: { nombre: '9-8-8 Suicide Crisis Line', linea: '9-8-8', nota: 'Llamada o texto, 24 horas', emergencia: '911' },
  ES: { nombre: 'Línea 024 de atención a la conducta suicida', linea: '024', nota: 'Gratuita, 24 horas', emergencia: '112' },
  PT: { nombre: 'Linha Nacional de Prevenção do Suicídio', linea: '1411', nota: 'Gratuita, 24 horas', emergencia: '112' },
  FR: { nombre: '3114, numéro national de prévention du suicide', linea: '3114', nota: 'Gratuito, 24 horas', emergencia: '112' },
  BR: { nombre: 'CVV, Centro de Valorização da Vida', linea: '188', nota: 'Gratuita, 24 horas' },
  AR: { nombre: 'Centro de Asistencia al Suicida', linea: '0800 345 1435', nota: 'Gratuita en todo el país. En Gran Buenos Aires también: 135', emergencia: '911' },
  BO: { nombre: 'Teléfono de la Esperanza (La Paz)', linea: '2248486', nota: 'Solo para La Paz' },
  CL: { nombre: 'Línea de Prevención del Suicidio', linea: '*4141', nota: 'Gratuita desde celular, 24 horas' },
  CO: { nombre: 'Línea 106', linea: '106', nota: 'Gratuita, 24 horas', emergencia: '123' },
  EC: { nombre: 'Teléfono de la Esperanza (Quito)', linea: '(02) 600 0477', nota: 'Solo para Quito', emergencia: '911' },
  SV: { nombre: 'Ministerio de Salud', linea: '131', nota: 'Elige tu departamento y luego la opción de salud mental' },
  GT: { nombre: 'ALMA (FUNDEGUA)', linea: '1582', nota: 'También por WhatsApp: 3007-1582' },
  HN: { nombre: 'Teléfono de la Esperanza (San Pedro Sula)', linea: '2558-0808', nota: 'Solo para San Pedro Sula' },
  PA: { nombre: 'Línea 147 del MIDES', linea: '147', nota: 'Gratuita, 24 horas', emergencia: '911' },
  PE: { nombre: 'Línea 113 Salud', linea: '113', nota: 'Marca la opción 5 (salud mental)' },
};

const lineaDePais = (codigo) => LINEAS[codigo] || null;
module.exports = { LINEAS, lineaDePais };
