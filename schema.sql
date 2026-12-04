-- Base de datos nueva (Supabase > SQL Editor)
CREATE TABLE IF NOT EXISTS usuarios (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  nombre TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  rol TEXT CHECK (rol IN ('padre', 'hijo')) NOT NULL,
  codigo TEXT UNIQUE,
  recuperacion TEXT,
  reset_codigo TEXT,
  reset_expira TIMESTAMP WITH TIME ZONE,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS dispositivos (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  usuario_id UUID UNIQUE REFERENCES usuarios(id) ON DELETE CASCADE,
  token_push TEXT,
  ultima_lat DOUBLE PRECISION,
  ultima_lng DOUBLE PRECISION,
  ultima_actualizacion TIMESTAMP WITH TIME ZONE,
  precision_metros INTEGER,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vinculaciones (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  padre_id UUID REFERENCES usuarios(id) ON DELETE CASCADE,
  hijo_id UUID REFERENCES usuarios(id) ON DELETE CASCADE,
  creado_en TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  activo BOOLEAN DEFAULT TRUE,
  UNIQUE (padre_id, hijo_id)
);

CREATE TABLE IF NOT EXISTS alertas_ia (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  hijo_id UUID REFERENCES usuarios(id) ON DELETE CASCADE,
  texto TEXT,
  riesgo TEXT CHECK (riesgo IN ('bajo', 'medio', 'alto')),
  palabras_detectadas TEXT[],
  creado_en TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vinculaciones_padre ON vinculaciones(padre_id);
CREATE INDEX IF NOT EXISTS idx_vinculaciones_hijo ON vinculaciones(hijo_id);
CREATE INDEX IF NOT EXISTS idx_alertas_ia_hijo ON alertas_ia(hijo_id);
