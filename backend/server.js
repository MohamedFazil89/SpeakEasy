// ============================================================
//  SPEAK EASY — Complete Backend (single file)
//  Stack: Node.js + Express + Supabase + bcrypt + JWT
//
//  HOW TO RUN:
//  1. npm install express @supabase/supabase-js bcryptjs jsonwebtoken cors dotenv
//  2. Create a .env file (see bottom of this file for what's needed)
//  3. Run:  node server.js
//  4. API runs at http://localhost:4000
// ============================================================

require('dotenv').config();

const express    = require('express');
const cors       = require('cors');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const crypto     = require('crypto');
const { createClient } = require('@supabase/supabase-js');

const app  = express();
const PORT = process.env.PORT || 4000;

// ─────────────────────────────────────────────────────────────
//  SUPABASE CLIENT
// ─────────────────────────────────────────────────────────────
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

// ─────────────────────────────────────────────────────────────
//  MIDDLEWARE
// ─────────────────────────────────────────────────────────────
app.use(cors({ origin: '*', credentials: true }));
app.use(express.json());

// Simple request logger
app.use((req, _res, next) => {
  console.log(`${req.method} ${req.originalUrl}`);
  next();
});

// ─────────────────────────────────────────────────────────────
//  JWT HELPERS
// ─────────────────────────────────────────────────────────────
const JWT_SECRET  = process.env.JWT_SECRET || 'speakeasy_dev_secret_change_in_production';
const JWT_EXPIRES = '7d';

function createToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES });
}

// Middleware: protect a route — attach req.user if token is valid
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Login required.' });
  }
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
    next();
  } catch (err) {
    const msg = err.name === 'TokenExpiredError'
      ? 'Session expired. Please log in again.'
      : 'Invalid token. Please log in again.';
    return res.status(401).json({ error: msg });
  }
}

// ─────────────────────────────────────────────────────────────
//  HEALTH CHECK
// ─────────────────────────────────────────────────────────────
app.get('/health', (_req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

// =============================================================
//  AUTH ROUTES
// =============================================================

// ── POST /api/auth/signup ─────────────────────────────────────
// Body: { name, email, password, role?, level? }
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { name, email, password, role = 'student', level = null } = req.body;

    // Validate
    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Name, email, and password are required.' });
    }
    if (!/\S+@\S+\.\S+/.test(email)) {
      return res.status(400).json({ error: 'Invalid email address.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }

    // Check if email already exists
    const { data: existing } = await supabase
      .from('users')
      .select('id')
      .eq('email', email.toLowerCase())
      .maybeSingle();

    if (existing) {
      return res.status(409).json({ error: 'Email already registered.' });
    }

    // Hash the password
    const passwordHash = await bcrypt.hash(password, 12);

    // Create email verification token (only logged in dev — no real email needed)
    const verifyToken   = crypto.randomBytes(32).toString('hex');
    const verifyExpires = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

    // Save user to Supabase
    const { data: user, error } = await supabase
      .from('users')
      .insert({
        name,
        email:                email.toLowerCase(),
        password_hash:        passwordHash,
        role,
        level,
        email_verified:       false,
        verification_token:   verifyToken,
        verification_expires: verifyExpires,
        streak:               0,
      })
      .select('id, name, email, role, level, email_verified')
      .single();

    if (error) throw error;

    // Log verification link (no real email in dev)
    console.log(`\n📧  Verify link for ${user.email}:`);
    console.log(`    http://localhost:${PORT}/api/auth/verify-email?token=${verifyToken}\n`);

    // Issue JWT
    const token = createToken({ id: user.id, email: user.email, role: user.role });

    return res.status(201).json({
      message: 'Account created!',
      token,
      user: { id: user.id, name: user.name, email: user.email, role: user.role, level: user.level },
    });
  } catch (err) {
    console.error('signup error:', err);
    return res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── POST /api/auth/login ──────────────────────────────────────
// Body: { email, password }
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    // Fetch user with password hash
    const { data: user, error } = await supabase
      .from('users')
      .select('id, name, email, password_hash, role, level, email_verified')
      .eq('email', email.toLowerCase())
      .maybeSingle();

    if (error) throw error;

    // Same error for "not found" and "wrong password" (prevents email guessing)
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const token = createToken({ id: user.id, email: user.email, role: user.role });

    return res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email, role: user.role, level: user.level },
    });
  } catch (err) {
    console.error('login error:', err);
    return res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── GET /api/auth/verify-email?token=xxx ─────────────────────
app.get('/api/auth/verify-email', async (req, res) => {
  try {
    const { token } = req.query;
    if (!token) return res.status(400).json({ error: 'Token missing.' });

    const { data: user, error } = await supabase
      .from('users')
      .select('id, email_verified, verification_expires')
      .eq('verification_token', token)
      .maybeSingle();

    if (error) throw error;
    if (!user) return res.status(400).json({ error: 'Invalid or expired link.' });
    if (user.email_verified) return res.json({ message: 'Email already verified.' });

    if (new Date(user.verification_expires) < new Date()) {
      return res.status(400).json({ error: 'Link expired. Please sign up again.' });
    }

    await supabase
      .from('users')
      .update({ email_verified: true, verification_token: null, verification_expires: null })
      .eq('id', user.id);

    return res.json({ message: '✅ Email verified! You can now log in.' });
  } catch (err) {
    console.error('verify-email error:', err);
    return res.status(500).json({ error: 'Server error.' });
  }
});

// ── GET /api/auth/me  (protected) ────────────────────────────
app.get('/api/auth/me', requireAuth, async (req, res) => {
  try {
    const { data: user, error } = await supabase
      .from('users')
      .select('id, name, email, role, level, streak, email_verified')
      .eq('id', req.user.id)
      .single();

    if (error) throw error;
    return res.json({ user });
  } catch (err) {
    return res.status(500).json({ error: 'Server error.' });
  }
});

// ── PATCH /api/auth/profile  (protected) ─────────────────────
// Used after onboarding (role + level selection)
// Body: { name?, role?, level? }
app.patch('/api/auth/profile', requireAuth, async (req, res) => {
  try {
    const { name, role, level } = req.body;
    const updates = {};

    if (name)  updates.name  = name;
    if (role  && ['student','mentor'].includes(role))                           updates.role  = role;
    if (level && ['beginner','intermediate','advance'].includes(level))          updates.level = level;

    if (!Object.keys(updates).length) {
      return res.status(400).json({ error: 'Nothing to update.' });
    }

    const { data: user, error } = await supabase
      .from('users')
      .update(updates)
      .eq('id', req.user.id)
      .select('id, name, email, role, level')
      .single();

    if (error) throw error;
    return res.json({ user });
  } catch (err) {
    return res.status(500).json({ error: 'Server error.' });
  }
});

// =============================================================
//  MENTOR ROUTES
// =============================================================

// ── GET /api/mentors ─────────────────────────────────────────
// Query: ?search=ramya  ?level=A1,B2  ?price_min=100  ?price_max=500
app.get('/api/mentors', async (req, res) => {
  try {
    const { search, level, price_min, price_max } = req.query;

    let query = supabase
      .from('mentors')
      .select('id, name, role, students, duration, price, rating, level, emoji, color, about, student_names')
      .order('rating', { ascending: false });

    if (search) {
      query = query.or(`name.ilike.%${search}%,role.ilike.%${search}%`);
    }
    if (level) {
      query = query.in('level', level.split(',').map(l => l.trim()));
    }
    if (price_min) query = query.gte('price', Number(price_min));
    if (price_max) query = query.lte('price', Number(price_max));

    const { data: mentors, error } = await query;
    if (error) throw error;

    return res.json({ mentors: mentors || [] });
  } catch (err) {
    console.error('get mentors error:', err);
    return res.status(500).json({ error: 'Could not load mentors.' });
  }
});

// ── GET /api/mentors/:id ──────────────────────────────────────
app.get('/api/mentors/:id', async (req, res) => {
  try {
    const { data: mentor, error } = await supabase
      .from('mentors')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();

    if (error) throw error;
    if (!mentor) return res.status(404).json({ error: 'Mentor not found.' });

    return res.json({ mentor });
  } catch (err) {
    return res.status(500).json({ error: 'Server error.' });
  }
});

// ── GET /api/mentors/:id/slots ────────────────────────────────
// Returns slots grouped as { today: [...], tomorrow: [...], day3: [...] }
app.get('/api/mentors/:id/slots', async (req, res) => {
  try {
    const { data: rows, error } = await supabase
      .from('mentor_slots')
      .select('id, day_label, time_label, booked')
      .eq('mentor_id', req.params.id)
      .order('id');

    if (error) throw error;

    // Group by day
    const slots = { today: [], tomorrow: [], day3: [] };
    (rows || []).forEach(r => {
      if (slots[r.day_label]) {
        slots[r.day_label].push({ id: r.id, time: r.time_label, booked: r.booked });
      }
    });

    return res.json({ slots });
  } catch (err) {
    return res.status(500).json({ error: 'Could not load slots.' });
  }
});

// ── POST /api/mentors/:id/book  (protected) ───────────────────
// Body: { slot_id }
app.post('/api/mentors/:id/book', requireAuth, async (req, res) => {
  try {
    const { slot_id } = req.body;
    if (!slot_id) return res.status(400).json({ error: 'slot_id is required.' });

    // Get the slot
    const { data: slot, error: slotErr } = await supabase
      .from('mentor_slots')
      .select('id, booked, mentor_id')
      .eq('id', slot_id)
      .eq('mentor_id', req.params.id)
      .maybeSingle();

    if (slotErr) throw slotErr;
    if (!slot)        return res.status(404).json({ error: 'Slot not found.' });
    if (slot.booked)  return res.status(409).json({ error: 'Slot already booked. Pick another time.' });

    await supabase
      .from('mentor_slots')
      .update({ booked: true, booked_by: req.user.id })
      .eq('id', slot_id);

    return res.json({ message: '✅ Slot booked!' });
  } catch (err) {
    return res.status(500).json({ error: 'Could not book slot.' });
  }
});

// =============================================================
//  GAMES ROUTES
// =============================================================

// ── GET /api/games ────────────────────────────────────────────
app.get('/api/games', async (_req, res) => {
  try {
    const { data: games, error } = await supabase
      .from('games')
      .select('id, title, description, type, icon, color')
      .order('id');

    if (error) throw error;
    return res.json({ games: games || [] });
  } catch (err) {
    return res.status(500).json({ error: 'Could not load games.' });
  }
});

// ── GET /api/games/sessions/mine  (protected) ─────────────────
// IMPORTANT: this must come BEFORE /api/games/:id
// so Express doesn't treat "sessions" as a game ID
app.get('/api/games/sessions/mine', requireAuth, async (req, res) => {
  try {
    const { data: sessions, error } = await supabase
      .from('game_sessions')
      .select('id, game_id, status, score, created_at')
      .eq('user_id', req.user.id)
      .order('created_at', { ascending: false });

    if (error) throw error;
    return res.json({ sessions: sessions || [] });
  } catch (err) {
    return res.status(500).json({ error: 'Could not load sessions.' });
  }
});

// ── GET /api/games/:id  (with questions) ─────────────────────
app.get('/api/games/:id', async (req, res) => {
  try {
    const { data: game, error: gameErr } = await supabase
      .from('games')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();

    if (gameErr) throw gameErr;
    if (!game) return res.status(404).json({ error: 'Game not found.' });

    const { data: questions, error: qErr } = await supabase
      .from('game_questions')
      .select('id, type, content, options, answer, order_index, metadata')
      .eq('game_id', req.params.id)
      .order('order_index');

    if (qErr) throw qErr;

    return res.json({ game: { ...game, questions: questions || [] } });
  } catch (err) {
    return res.status(500).json({ error: 'Could not load game.' });
  }
});

// ── POST /api/games/sessions  (protected) ────────────────────
// Body: { game_id }
app.post('/api/games/sessions', requireAuth, async (req, res) => {
  try {
    const { game_id } = req.body;
    if (!game_id) return res.status(400).json({ error: 'game_id is required.' });

    const { data: session, error } = await supabase
      .from('game_sessions')
      .insert({ user_id: req.user.id, game_id, status: 'in_progress', score: 0 })
      .select('id, game_id, status, score, created_at')
      .single();

    if (error) throw error;
    return res.status(201).json({ session });
  } catch (err) {
    return res.status(500).json({ error: 'Could not create session.' });
  }
});

// ── PATCH /api/games/sessions/:sessionId  (protected) ────────
// Body: { score?, status?, answers? }
app.patch('/api/games/sessions/:sessionId', requireAuth, async (req, res) => {
  try {
    const { score, status, answers } = req.body;

    const { data: session, error: fetchErr } = await supabase
      .from('game_sessions')
      .select('id, user_id, status')
      .eq('id', req.params.sessionId)
      .maybeSingle();

    if (fetchErr) throw fetchErr;
    if (!session) return res.status(404).json({ error: 'Session not found.' });
    if (session.user_id !== req.user.id) return res.status(403).json({ error: 'Access denied.' });
    if (session.status === 'completed') return res.status(409).json({ error: 'Session already completed.' });

    const updates = {};
    if (score   !== undefined) updates.score   = score;
    if (status)                updates.status  = status;
    if (answers !== undefined) updates.answers = answers;

    const { data: updated, error: updateErr } = await supabase
      .from('game_sessions')
      .update(updates)
      .eq('id', req.params.sessionId)
      .select('id, game_id, status, score, created_at')
      .single();

    if (updateErr) throw updateErr;
    return res.json({ session: updated });
  } catch (err) {
    return res.status(500).json({ error: 'Could not update session.' });
  }
});

// =============================================================
//  USER ROUTES
// =============================================================

// ── GET /api/users/profile  (protected) ──────────────────────
app.get('/api/users/profile', requireAuth, async (req, res) => {
  try {
    const { data: user, error } = await supabase
      .from('users')
      .select('id, name, email, role, level, streak, email_verified')
      .eq('id', req.user.id)
      .single();

    if (error) throw error;
    return res.json({ user });
  } catch (err) {
    return res.status(500).json({ error: 'Could not load profile.' });
  }
});

// ── PATCH /api/users/profile  (protected) ────────────────────
// Body: { name?, email?, level? }
app.patch('/api/users/profile', requireAuth, async (req, res) => {
  try {
    const { name, email, level } = req.body;
    const updates = {};

    if (name)  updates.name  = name;
    if (level) updates.level = level;

    if (email) {
      // Check email isn't already taken by another user
      const { data: conflict } = await supabase
        .from('users')
        .select('id')
        .eq('email', email.toLowerCase())
        .neq('id', req.user.id)
        .maybeSingle();

      if (conflict) return res.status(409).json({ error: 'Email already in use.' });
      updates.email = email.toLowerCase();
    }

    if (!Object.keys(updates).length) {
      return res.status(400).json({ error: 'Nothing to update.' });
    }

    const { data: user, error } = await supabase
      .from('users')
      .update(updates)
      .eq('id', req.user.id)
      .select('id, name, email, role, level, streak')
      .single();

    if (error) throw error;
    return res.json({ user });
  } catch (err) {
    return res.status(500).json({ error: 'Could not update profile.' });
  }
});

// ── POST /api/users/streak  (protected) ──────────────────────
// Increments streak once per day. Safe to call multiple times.
app.post('/api/users/streak', requireAuth, async (req, res) => {
  try {
    const { data: user, error: fetchErr } = await supabase
      .from('users')
      .select('streak, last_streak_date')
      .eq('id', req.user.id)
      .single();

    if (fetchErr) throw fetchErr;

    const today     = new Date().toISOString().split('T')[0];
    const yesterday = new Date(Date.now() - 86_400_000).toISOString().split('T')[0];

    // Already updated today — no change
    if (user.last_streak_date === today) {
      return res.json({ streak: user.streak });
    }

    // Consecutive day → +1, otherwise reset to 1
    const newStreak = user.last_streak_date === yesterday ? (user.streak || 0) + 1 : 1;

    await supabase
      .from('users')
      .update({ streak: newStreak, last_streak_date: today })
      .eq('id', req.user.id);

    return res.json({ streak: newStreak });
  } catch (err) {
    return res.status(500).json({ error: 'Could not update streak.' });
  }
});

// =============================================================
//  404 + GLOBAL ERROR HANDLER
// =============================================================
app.use((req, res) => {
  res.status(404).json({ error: `Not found: ${req.method} ${req.originalUrl}` });
});

app.use((err, _req, res, _next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: err.message || 'Internal server error' });
});

// =============================================================
//  START SERVER
// =============================================================
app.listen(PORT, () => {
  console.log(`\n🚀  Speak Easy backend running at http://localhost:${PORT}`);
  console.log(`    Health check: http://localhost:${PORT}/health\n`);
});


// =============================================================
//  .env FILE — create this in the same folder as server.js
// =============================================================
//
//  PORT=4000
//
//  SUPABASE_URL=https://your-project-id.supabase.co
//  SUPABASE_SERVICE_ROLE_KEY=your-service-role-key
//
//  JWT_SECRET=any_random_string_at_least_32_chars_long
//
// =============================================================
//
//  ALL API ROUTES (quick reference)
//
//  AUTH
//    POST   /api/auth/signup          { name, email, password }
//    POST   /api/auth/login           { email, password }
//    GET    /api/auth/verify-email    ?token=xxx
//    GET    /api/auth/me              🔒
//    PATCH  /api/auth/profile         🔒 { name, role, level }
//
//  MENTORS
//    GET    /api/mentors              ?search=  ?level=A1,B2  ?price_min=  ?price_max=
//    GET    /api/mentors/:id
//    GET    /api/mentors/:id/slots
//    POST   /api/mentors/:id/book     🔒 { slot_id }
//
//  GAMES
//    GET    /api/games
//    GET    /api/games/:id            (includes questions)
//    POST   /api/games/sessions       🔒 { game_id }
//    PATCH  /api/games/sessions/:id   🔒 { score, status, answers }
//    GET    /api/games/sessions/mine  🔒
//
//  USERS
//    GET    /api/users/profile        🔒
//    PATCH  /api/users/profile        🔒 { name, email, level }
//    POST   /api/users/streak         🔒
//
//  🔒 = requires  Authorization: Bearer <token>  header
//
// =============================================================