require('dotenv').config()
const e = require('express')
const express = require('express')
const session = require('express-session')
const MySQLStore = require('express-mysql-session')(session)
const mysql = require('mysql2/promise')

const app = express()
app.use(express.static('public'))
app.use(express.urlencoded({ extended: true }))
app.use(express.json())

const pool = mysql.createPool({
    host: process.env.MYSQL_HOST,
    user: process.env.MYSQL_USER,
    password: process.env.MYSQL_PASSWORD,
    database: process.env.MYSQL_DATABASE
})
const sessionStore = new MySQLStore({}, pool)

app.use(session({
    key: 'session_cookie',
    secret: process.env.SESSION_SECRET,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: { 
        maxAge: 1000 * 60 * 60 * 24,
        httpOnly: true,
        secure: false,
        sameSite: 'lax'
    } 
}))
//seccion de bd
app.post('/anadirUsuario', async (req, res) => {
    const { nombre, password, email, tipoUsuario} = req.body
    if (!nombre || !password || !email || !tipoUsuario) {
        return res.status(400).json({ mensaje: 'Faltan datos requeridos' })
    }
    if (email.indexOf('@') === -1   ) {
        return res.status(400).json({ mensaje: 'Correo electrónico inválido' })
    }
    try {
    await pool.query('INSERT INTO sesion (nombre, contrasena, correo, sesion) VALUES (?, ?, ?, ?)', 
    [nombre, password, email, tipoUsuario])
        res.status(200).json({ mensaje: 'Usuario agregado correctamente' })
    } catch (error) {
        console.error('Error al insertar usuario:', error)
        res.status(500).json({ mensaje: 'Error al registrar el usuario' })
    }

})


//sección de sesiones
app.post('/login',async (req, res) => {
    const { email, password } = req.body

    if (!email || !password) return res.status(400).json({ error: "Email y contraseña son obligatorios." });

    try {
    const [rows] = await pool.query(
      'SELECT * FROM sesion WHERE correo = ? AND contrasena = ?',
      [email, password]
    )

    if (rows.length === 0) {
      return res.status(401).json({ mensaje: 'Correo o contraseña incorrectos' })
    }

    const user = rows[0]

    req.session.userId = user.id_usu
    req.session.username = user.nombre
    req.session.tipoUsuario = user.sesion
    console.log('Sesión iniciada:', req.session);
    res.redirect('/index.html');
  } catch (error) {
    console.error('Error al iniciar sesión:', error)
    res.status(500).json({ mensaje: 'Error al iniciar sesión' })
  }


})

app.post('/logout', (req, res) => {
    req.session.destroy(err => {
    if (err) return res.status(500).json({ mensaje: 'Error al cerrar sesión' })
    res.clearCookie('sid')
    res.json({ mensaje: 'Has cerrado sesión' })
    })
})

function requireAuth(req, res, next) {
    if (req.session && req.session.userId) return next()
    res.status(401).json({ mensaje: 'No autorizado' })
}

app.get('/perfil', requireAuth, (req, res) => {
    res.json({ id: req.session.userId, usuario: req.session.username })
})

app.get('/api/usuario', (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'No has iniciado sesión' });
  }

  res.json({
    nombre: req.session.username,
    tipo: req.session.tipoUsuario
  });
});

const port = process.env.PORT || 5000
app.listen(port, () => console.log(`Servidor en http://localhost:${port}`))
