const path = require('path');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const express = require('express');
const session = require('express-session');
require('./auth'); // your passport strategy config
const usermodel = require('./models/user');
const passport = require('passport');

const app = express();

// ===== Middleware =====
app.use(session({
  secret: 'supersecretkey',   // use same secret everywhere
  resave: false,
  saveUninitialized: false
}));
app.use(passport.authenticate('session'));
app.use(passport.initialize());
app.use(passport.session());
app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'sidethings')));

app.set("view engine", "ejs");

// ===== Auth Middleware =====
function isloggedin(req, res, next) {
  // 1. If Google OAuth session exists
  if (req.user) {
    return next();
  }

  // 2. Otherwise, check JWT token from cookie
  const token = req.cookies.token;
  if (!token) {
    return res.sendStatus(401); // unauthorized
  }

  try {
    const decoded = jwt.verify(token, "supersecretkey"); // match same secret
    req.user = { username: decoded.username }; // attach user info
    return next();
  } catch (err) {
    return res.sendStatus(401);
  }
}

// ===== Routes =====

// Protected homepage
app.get('/protected/homepage', isloggedin, function (req, res) {
  res.render('successlanding', { user: req.user });
});

// Google OAuth routes
app.get('/auth/google',
  passport.authenticate('google', { scope: ['email', 'profile'] })
);

app.get('/google/callback',
  passport.authenticate('google', {
    successRedirect: '/protected/homepage',
    failureRedirect: '/auth/failure'
  })
);

app.get('/auth/failure', function (req, res) {
  res.send("Something went wrong");
});

// Local logout confirmation
app.get('/logout-confirm', function (req, res) {
  res.render('logout-confirm');
});

// Logout (clears both Google session + JWT cookie)
app.get('/logout', function (req, res, next) {
  req.logout(function (err) {
    if (err) { return next(err); }
    req.session.destroy();
    res.clearCookie("token"); // clear JWT cookie
    res.redirect('/');
  });
});

// Landing page
app.get('/', function (req, res) {
  res.render('landing');
});

// Signup page
app.get('/signup', function (req, res) {
  res.render('signup', { error: null });
});

// Signup logic
app.post('/signup', async (req, res) => {
  let { username, email, password, confpassword } = req.body;

  if (password !== confpassword) {
    return res.send("Passwords do not match");
  }

  bcrypt.genSalt(10, function (err, salt) {
    bcrypt.hash(password, salt, async (err, hash) => {
      let createduser = await usermodel.create({
        username,
        email,
        password: hash
      });
      let token = jwt.sign({ username }, "supersecretkey");
      res.cookie("token", token);
      res.render('signupsuccess');
    });
  });
});

// Login page
app.get('/login', function (req, res) {
  res.render('login');
});

// About page
app.get('/protected/about', isloggedin, function (req, res) {
  res.render('about');
});

// Contact page
app.get('/protected/contact', isloggedin, function (req, res) {
  res.render('contact');
});

// Login logic
app.post('/login', async (req, res) => {
  let user = await usermodel.findOne({ username: req.body.username });
  if (!user) {
    return res.send("Something went wrong. Try again");
  }

  bcrypt.compare(req.body.password, user.password, function (err, result) {
    if (result === true) {
      let token = jwt.sign({ username: user.username }, "supersecretkey");
      res.cookie("token", token);
      res.render('loginsuccess');
    } else {
      res.send("Invalid credentials. Try again");
    }
  });
});

// ===== Start Server =====
app.listen(5000, () => {
  console.log("Server running on http://localhost:5000");
});
