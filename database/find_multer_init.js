const fs = require("fs");
const path = require("path");

const serverPath = path.join(__dirname, "../backend/server.js");
const content = fs.readFileSync(serverPath, "utf8");
const lines = content.split("\n");

console.log("Searching for multer/upload initialization in server.js...");
lines.forEach((line, idx) => {
  if (line.includes("multer(") || line.includes("diskStorage") || line.includes("const upload")) {
    console.log(`Line ${idx + 1}: ${line.trim()}`);
  }
});
