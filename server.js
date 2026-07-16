require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const morgan = require('morgan');
const winston = require('winston');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

// ---------- Logging con winston ----------
const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  transports: [
    new winston.transports.File({ filename: 'security.log' }),
    new winston.transports.Console()
  ]
});

app.use(express.json());
app.use(morgan('dev')); // logs de cada request en consola

// ---------- Persistencia de usuarios en users.json ----------
const USERS_FILE = './users.json';

let users = []; // { username, passwordHash, role }
if (fs.existsSync(USERS_FILE)) {
  try {
    users = JSON.parse(fs.readFileSync(USERS_FILE, 'utf-8'));
    logger.info(`Usuarios cargados desde disco: ${users.length}`);
  } catch (err) {
    logger.error('Error al leer users.json, iniciando con lista vacía');
    users = [];
  }
}

const guardarUsuarios = () => {
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
};

// ---------- Registro de usuario (para poder hacer login luego) ----------
app.post('/register', async (req, res) => {
  const { username, password, role } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'username y password son requeridos' });
  }

  const existe = users.find(u => u.username === username);
  if (existe) {
    return res.status(409).json({ error: 'El usuario ya existe' });
  }

  const passwordHash = await bcrypt.hash(password, 10);
  const nuevoUsuario = {
    username,
    passwordHash,
    role: role === 'admin' ? 'admin' : 'user' // por defecto "user"
  };

  users.push(nuevoUsuario);
  guardarUsuarios();
  logger.info(`Usuario registrado: ${username}`);

  res.status(201).json({ message: 'Usuario creado', username, role: nuevoUsuario.role });
});

// ---------- Login ----------
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username);

  if (!user) {
    logger.warn(`Intento de login fallido (usuario no existe): ${username}`);
    return res.status(401).json({ error: 'Credenciales inválidas' });
  }

  const passwordValida = await bcrypt.compare(password, user.passwordHash);
  if (!passwordValida) {
    logger.warn(`Intento de login fallido (password incorrecto): ${username}`);
    return res.status(401).json({ error: 'Credenciales inválidas' });
  }

  const token = jwt.sign(
    { username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: '1h' }
  );

  logger.info(`Login exitoso: ${username}`);
  res.json({ token });
});

// ---------- Middleware: verificar token ----------
const verifyToken = (req, res, next) => {
  const authHeader = req.header('Authorization');
  if (!authHeader) {
    logger.warn('Acceso denegado: sin token');
    return res.status(403).json({ error: 'Acceso denegado, token requerido' });
  }

  const token = authHeader.toLowerCase().startsWith('bearer ')
    ? authHeader.slice(7)
    : authHeader;

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      logger.warn('Token inválido o expirado');
      return res.status(403).json({ error: 'Token inválido o expirado' });
    }
    req.user = decoded;
    next();
  });
};

// ---------- Middleware: verificar rol ----------
const checkRole = (role) => (req, res, next) => {
  if (req.user.role !== role) {
    logger.warn(`Acceso prohibido: ${req.user.username} intentó acceder a ruta de ${role}`);
    return res.status(403).json({ error: 'No tienes permisos para esta acción' });
  }
  next();
};

// ---------- Rutas protegidas ----------
app.get('/secure', verifyToken, (req, res) => {
  res.json({ message: `Hola ${req.user.username}, esta es una ruta segura` });
});

app.get('/admin', verifyToken, checkRole('admin'), (req, res) => {
  res.json({ message: 'Bienvenido al panel de administración' });
});

// ---------- Ruta pública de prueba ----------
app.get('/', (req, res) => {
  res.json({ message: 'API funcionando correctamente' });
});

app.listen(PORT, () => {
  console.log(`API corriendo en http://localhost:${PORT}`);
});