const fs = require("fs");
const path = require("path");

const serverPath = path.join(__dirname, "../backend/server.js");
const content = fs.readFileSync(serverPath, "utf8");
const lines = content.split("\n");

console.log("Searching for MFA verify API in server.js...");
let start = -1;
lines.forEach((line, idx) => {
  if (line.includes('app.post("/api/auth/mfa/verify-email-otp"') || line.includes("app.post('/api/auth/mfa/verify-email-otp'")) {
    start = idx;
  }
});

if (start !== -1) {
  console.log(`Found starting at line ${start + 1}`);
  for (let i = start; i < start + 50 && i < lines.length; i++) {
    console.log(`${i + 1}: ${lines[i]}`);
  }
} else {
  console.log("MFA Verify API not found.");
}
