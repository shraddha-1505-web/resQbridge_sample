const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;

const GOOGLE_CLIENT_ID = '792733229277-h3cqpger8u1qre4u0jouq0ci3uva7tfb.apps.googleusercontent.com';

const GOOGLE_CLIENT_SECRET= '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'

passport.use(new GoogleStrategy({
    clientID: GOOGLE_CLIENT_ID,
    clientSecret: GOOGLE_CLIENT_SECRET,
    callbackURL: "http://localhost:5000/google/callback",
    passReqToCallback: true
  },
  function(req, accessToken, refreshToken, profile, done) {
    return done(null, profile);
  }
));


passport.serializeUser(function(user,done){
    done(null,user);
})

passport.deserializeUser(function(user,done){
    done(null,user);
})