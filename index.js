require("dotenv").config();
const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

const Users = require("./models/AuthSchema");
const Verification = require("./models/VerificationSchema");
const authMiddleware = require("./middleware/authMiddleware");

const app = express();
const PORT = process.env.PORT || 7000;

// Middleware
app.use(cors({ origin: process.env.CLIENT_URL }));
app.use(express.json());

// MongoDB connection
mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("✅ MongoDB connected"))
  .catch((err) => console.error("❌ MongoDB connection error:", err));

// Nodemailer transporter
const transporter = nodemailer.createTransport({
  host: "smtp.gmail.com",
  port: 465,
  secure: true, // SSL
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

// Health check route
app.get("/", (req, res) => {
  res.send("Express + MongoDB + JWT Auth is running!");
});

// 1️⃣ Signup - Send verification code
app.post("/api/signup", async (req, res) => {
  const { name, email, password } = req.body;

  try {
    const existingUser = await Users.findOne({ email });
    if (existingUser) return res.status(400).json({ message: "User already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);
    const verificationCode = crypto.randomInt(100000, 999999).toString();

    await Verification.findOneAndUpdate(
      { email },
      {
        email,
        code: verificationCode,
        userData: { name, email, password: hashedPassword },
        createdAt: new Date(),
      },
      { upsert: true, new: true }
    );

    await transporter.sendMail({
      from: `"HostBridge Support" <${process.env.EMAIL_USER}>`,
      to: email,
      subject: "Verify Your Email - HostBridge",
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #ddd; border-radius: 8px;">
          <h2 style="color: #4CAF50; text-align: center;">Email Verification</h2>
          <p>Hello <strong>${name}</strong>,</p>
          <p>Please use the verification code below to complete your registration:</p>
          <div style="background: #f4f4f4; padding: 15px; text-align: center; margin: 20px 0; border-radius: 5px; font-size: 24px; letter-spacing: 4px; font-weight: bold;">
            ${verificationCode}
          </div>
          <p>This code will expire in 30 minutes.</p>
        </div>
      `,
    });

    return res.status(200).json({ message: "Verification code sent to email" });
  } catch (error) {
    console.error("❌ Signup error:", error);
    return res.status(500).json({ message: "Internal server error" });
  }
});

// 2️⃣ Verify code - Save user and return JWT
app.post("/api/verify-code", async (req, res) => {
  const { email, code } = req.body;

  if (!email || !code) return res.status(400).json({ message: "Email and code are required" });

  try {
    const verification = await Verification.findOne({ email });
    if (!verification) return res.status(400).json({ message: "No pending verification" });

    const isExpired = Date.now() - new Date(verification.createdAt).getTime() > 30 * 60 * 1000;
    if (isExpired) {
      await Verification.deleteOne({ email });
      return res.status(400).json({ message: "Verification code expired" });
    }

    if (verification.code !== code) return res.status(400).json({ message: "Invalid code" });

    const newUser = new Users(verification.userData);
    await newUser.save();
    await Verification.deleteOne({ email });

    // Generate JWT token
    const token = jwt.sign({ id: newUser._id, email: newUser.email }, process.env.JWT_SECRET, {
      expiresIn: "7d",
    });

    return res.status(201).json({
      message: "User verified successfully",
      token,
      user: { id: newUser._id, name: newUser.name, email: newUser.email },
    });
  } catch (error) {
    console.error("❌ Verify code error:", error);
    return res.status(500).json({ message: "Internal server error" });
  }
});

// 3️⃣ Login - Return JWT
app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ message: "Email and password required" });

  try {
    const user = await Users.findOne({ email });
    if (!user) return res.status(400).json({ message: "User not found" });

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) return res.status(400).json({ message: "Invalid password" });

    const token = jwt.sign({ id: user._id, email: user.email }, process.env.JWT_SECRET, {
      expiresIn: "7d",
    });

    return res.status(200).json({
      message: "Login successful",
      token,
      user: { id: user._id, name: user.name, email: user.email },
    });
  } catch (error) {
    console.error("❌ Login error:", error);
    return res.status(500).json({ message: "Internal server error" });
  }
});

// 4️⃣ Example Protected Route
app.get("/api/protected", authMiddleware, (req, res) => {
  res.json({ message: "✅ You are authorized!", user: req.user });
});

app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
