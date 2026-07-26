const fs = require("fs");
const path = require("path");

const pagePath = path.join(__dirname, "../frontend/src/pages/user/dashboard/page.tsx");
const content = fs.readFileSync(pagePath, "utf8");
const lines = content.split("\n");

console.log("Searching for activeTab conditionals in page.tsx...");
let found = 0;
lines.forEach((line, idx) => {
  if (line.includes("activeTab ===") && (line.includes("scanner") || line.includes("history") || line.includes("activity"))) {
    found++;
    if (found <= 10) {
      console.log(`Line ${idx + 1}: ${line.trim()}`);
    }
  }
});
