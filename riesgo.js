// Detección de señales de riesgo en los textos del espacio personal del hijo/a.
// Por ahora usa frases clave (sin acentos, en minúsculas). Gana siempre el riesgo más alto.
const normalizar = (t) =>
  String(t).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');

const REGLAS = [
  { riesgo: 'alto', categoria: 'suicidio', frases: [
    'suicid', 'quitarme la vida', 'quiero morir', 'quiero morirme', 'me quiero morir',
    'no quiero vivir', 'no quiero seguir viviendo', 'ya no quiero seguir', 'acabar con mi vida',
    'terminar con todo', 'mejor muerto', 'mejor muerta', 'no vale la pena vivir', 'quiero desaparecer',
  ]},
  { riesgo: 'alto', categoria: 'autolesion', frases: [
    'autolesion', 'hacerme dano', 'me hago cortes', 'me lastimo', 'lastimarme',
  ]},
  { riesgo: 'medio', categoria: 'bullying', frases: [
    'bullying', 'me hacen bullying', 'me molestan', 'se burlan de mi', 'me pegan',
    'me golpean', 'me amenazan', 'nadie me habla', 'no tengo amigos',
  ]},
  { riesgo: 'medio', categoria: 'malestar', frases: [
    'cansado de la vida', 'cansada de la vida', 'cansado de todo', 'cansada de todo',
    'ya no aguanto', 'no aguanto mas', 'depresion', 'deprimido', 'deprimida',
    'sin esperanza', 'nadie me quiere', 'me odio', 'odio mi vida', 'no sirvo para nada',
    'me siento solo', 'me siento sola', 'ataque de panico', 'ansiedad',
  ]},
];

function analizarTexto(texto) {
  const t = normalizar(texto);
  const hallazgos = REGLAS
    .map((r) => ({ ...r, palabras: r.frases.filter((f) => t.includes(f)) }))
    .filter((r) => r.palabras.length > 0);

  if (hallazgos.length === 0) return { riesgo: 'bajo', categoria: null, palabras: [] };

  const principal = hallazgos.find((h) => h.riesgo === 'alto') || hallazgos[0];
  return {
    riesgo: principal.riesgo,
    categoria: principal.categoria,
    palabras: hallazgos.flatMap((h) => h.palabras),
  };
}

module.exports = { analizarTexto };
