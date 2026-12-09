CREATE TABLE libros (
    id         SERIAL PRIMARY KEY,
    titulo     TEXT    NOT NULL,
    autor      TEXT    NOT NULL,
    anio       INTEGER NOT NULL,
    ejemplares INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE prestamos (
    id       SERIAL PRIMARY KEY,
    libro_id INTEGER NOT NULL REFERENCES libros (id),
    lector   TEXT    NOT NULL,
    fecha    DATE    NOT NULL DEFAULT CURRENT_DATE
);

CREATE TABLE personal (
    id       SERIAL PRIMARY KEY,
    usuario  TEXT NOT NULL UNIQUE,
    hash     TEXT NOT NULL,
    puesto   TEXT NOT NULL
);

INSERT INTO libros (titulo, autor, anio, ejemplares) VALUES
    ('Cien anos de soledad',        'Gabriel Garcia Marquez', 1967, 4),
    ('El amor en los tiempos del colera', 'Gabriel Garcia Marquez', 1985, 2),
    ('Pedro Paramo',                'Juan Rulfo',             1955, 3),
    ('El llano en llamas',          'Juan Rulfo',             1953, 1),
    ('La region mas transparente',  'Carlos Fuentes',         1958, 2),
    ('Aura',                        'Carlos Fuentes',         1962, 5),
    ('Rayuela',                     'Julio Cortazar',         1963, 2),
    ('Ficciones',                   'Jorge Luis Borges',      1944, 3),
    ('El Aleph',                    'Jorge Luis Borges',      1949, 1),
    ('Como agua para chocolate',    'Laura Esquivel',         1989, 4);

INSERT INTO prestamos (libro_id, lector, fecha) VALUES
    (3, 'ana.ramirez', '2026-11-20'),
    (7, 'luis.mendoza', '2026-11-28');

INSERT INTO personal (usuario, hash, puesto) VALUES
    ('jefatura',  '$2b$12$K9pLq1sVn8oYd3fUwQe2Ru7ZxA4cHbTgMjN6vP0iE5yS1kD8aC3nO', 'coordinacion'),
    ('ventanilla','$2b$12$T4mXz7bRc2hJk9wLp5aQSu1YvD6gNfEoM3tB8iH0rU2sV7xC5dZ1e', 'atencion'),
    ('sistemas',  '$2b$12$P1nQ8vY3dK6zM2aL9jR5Wu4TxB7cFgHoE0sN6iJ2kU8rV3yD1bZ4f', 'ti');
