const fs = require("fs");
const path = require("path");

const serverPath = path.join(__dirname, "../backend/server.js");
const content = fs.readFileSync(serverPath, "utf8");
const lines = content.split("\n");

console.log("Searching for CREATE TABLE queries in server.js...");
lines.forEach((line, idx) => {
  if (line.includes("CREATE TABLE IF NOT EXISTS")) {
    console.log(`Line ${idx + 1}: ${line.trim()}`);
  }
});
