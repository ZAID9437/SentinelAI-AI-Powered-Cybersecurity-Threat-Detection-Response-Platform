const fs = require("fs");
const path = require("path");

const pagePath = path.join(__dirname, "../frontend/src/pages/user/dashboard/page.tsx");
const content = fs.readFileSync(pagePath, "utf8");
const lines = content.split("\n");

console.log("Searching for tab handlers in page.tsx...");
lines.forEach((line, idx) => {
  if (line.includes("Tab") && (line.includes("function") || line.includes("const ") || line.includes("let "))) {
    console.log(`Line ${idx + 1}: ${line.trim()}`);
  }
});
