const mongoose = require("mongoose");

const VerificationSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  code: { type: String, required: true },
  userData: {
    name: String,
    email: String,
    password: String,
  },
  createdAt: { type: Date, default: Date.now, expires: 1800 }, 
  // expires: 1800 = 30 minutes
});

module.exports = mongoose.model("Verification", VerificationSchema);
