require("dotenv").config();
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const pool = require("./db"); // uses your db.js

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || "change_me";

app.use(cors());
app.use(express.json());
app.use(express.static("public"));

const db = pool.promise();

// test DB
db.query("SELECT 1")
  .then(() => console.log("Connected to MySQL database"))
  .catch((err) => console.error("DB connection error:", err));

// ---------------- JWT MIDDLEWARE ----------------
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"]; // "Bearer token"
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({ message: "Token missing" });
  }

  jwt.verify(token, JWT_SECRET, function (err, user) {
    if (err) {
      return res.status(403).json({ message: "Invalid token" });
    }
    req.user = user; // { userId, username }
    next();
  });
}

// ---------------- AUTH ROUTES -------------------

// Register (create user in users table)
app.post("/register", async function (req, res) {
  try {
    const username = req.body.username;
    const password = req.body.password;

    if (!username || !password) {
      return res
        .status(400)
        .json({ message: "Username and password required" });
    }

    const hash = await bcrypt.hash(password, 10);

    await db.query(
      "INSERT INTO users (username, password_hash) VALUES (?, ?)",
      [username, hash]
    );

    res.status(201).json({ message: "User registered" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Registration failed" });
  }
});

// Login (returns JWT)
app.post("/login", async function (req, res) {
  try {
    const username = req.body.username;
    const password = req.body.password;

    const result = await db.query(
      "SELECT * FROM users WHERE username = ?",
      [username]
    );
    const rows = result[0];

    if (rows.length === 0) {
      return res
        .status(401)
        .json({ message: "Invalid username or password" });
    }

    const user = rows[0];
    const match = await bcrypt.compare(password, user.password_hash);

    if (!match) {
      return res
        .status(401)
        .json({ message: "Invalid username or password" });
    }

    const token = jwt.sign(
      { userId: user.id, username: user.username },
      JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.json({ token: token });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Login failed" });
  }
});

// ---------------- OPEN STUDENT ROUTES (for UI) ----------------

// these are used by your index.html
app.get("/students", async function (req, res) {
  try {
    const result = await db.query("SELECT * FROM students ORDER BY id");
    const rows = result[0];
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Error fetching students" });
  }
});

app.post("/students", async function (req, res) {
  try {
    const body = req.body;
    const firstName = body.firstName;
    const lastName = body.lastName;
    const email = body.email;
    const department = body.department || null;
    const dob = body.dob || null;

    const result = await db.query(
      "INSERT INTO students (first_name, last_name, email, department, dob) VALUES (?, ?, ?, ?, ?)",
      [firstName, lastName, email, department, dob]
    );

    res.status(201).json({ id: result[0].insertId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Error creating student" });
  }
});

app.put("/students/:id", async function (req, res) {
  try {
    const id = req.params.id;
    const body = req.body;
    const firstName = body.firstName;
    const lastName = body.lastName;
    const email = body.email;
    const department = body.department || null;
    const dob = body.dob || null;

    await db.query(
      "UPDATE students SET first_name = ?, last_name = ?, email = ?, department = ?, dob = ? WHERE id = ?",
      [firstName, lastName, email, department, dob, id]
    );

    res.json({ message: "Student updated" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Error updating student" });
  }
});

app.delete("/students/:id", async function (req, res) {
  try {
    const id = req.params.id;
    await db.query("DELETE FROM students WHERE id = ?", [id]);
    res.json({ message: "Student deleted" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Error deleting student" });
  }
});

// -------- PROTECTED STUDENT ROUTES (JWT required) --------

// same CRUD, but under /secure/students and requires authenticateToken

app.get("/secure/students", authenticateToken, async function (req, res) {
  try {
    const result = await db.query("SELECT * FROM students ORDER BY id");
    const rows = result[0];
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Error fetching students" });
  }
});

app.post("/secure/students", authenticateToken, async function (req, res) {
  try {
    const body = req.body;
    const firstName = body.firstName;
    const lastName = body.lastName;
    const email = body.email;
    const department = body.department || null;
    const dob = body.dob || null;

    const result = await db.query(
      "INSERT INTO students (first_name, last_name, email, department, dob) VALUES (?, ?, ?, ?, ?)",
      [firstName, lastName, email, department, dob]
    );

    res.status(201).json({ id: result[0].insertId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Error creating student" });
  }
});

app.put("/secure/students/:id", authenticateToken, async function (req, res) {
  try {
    const id = req.params.id;
    const body = req.body;
    const firstName = body.firstName;
    const lastName = body.lastName;
    const email = body.email;
    const department = body.department || null;
    const dob = body.dob || null;

    await db.query(
      "UPDATE students SET first_name = ?, last_name = ?, email = ?, department = ?, dob = ? WHERE id = ?",
      [firstName, lastName, email, department, dob, id]
    );

    res.json({ message: "Student updated" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Error updating student" });
  }
});

app.delete(
  "/secure/students/:id",
  authenticateToken,
  async function (req, res) {
    try {
      const id = req.params.id;
      await db.query("DELETE FROM students WHERE id = ?", [id]);
      res.json({ message: "Student deleted" });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: "Error deleting student" });
    }
  }
);

// --------------- START SERVER -------------------
app.listen(PORT, function () {
  console.log("Server running on port " + PORT);
});