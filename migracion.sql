-- Si YA tienes la base creada con el schema anterior, ejecuta esto una sola vez.
ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS codigo TEXT UNIQUE;
ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS recuperacion TEXT;
ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS reset_codigo TEXT;
ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS reset_expira TIMESTAMP WITH TIME ZONE;

CREATE TABLE IF NOT EXISTS alertas_ia (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  hijo_id UUID REFERENCES usuarios(id) ON DELETE CASCADE,
  texto TEXT,
  riesgo TEXT CHECK (riesgo IN ('bajo', 'medio', 'alto')),
  palabras_detectadas TEXT[],
  creado_en TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'dispositivos_usuario_id_key') THEN
    DELETE FROM dispositivos a USING dispositivos b WHERE a.usuario_id = b.usuario_id AND a.ctid < b.ctid;
    ALTER TABLE dispositivos ADD CONSTRAINT dispositivos_usuario_id_key UNIQUE (usuario_id);
  END IF;
END $$;
