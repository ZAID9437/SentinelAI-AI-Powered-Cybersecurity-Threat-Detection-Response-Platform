const fs = require("fs");
const path = require("path");

const panelPath = path.join(__dirname, "../frontend/src/app/dashboard/threats/EmailScannerPanel.tsx");
const content = fs.readFileSync(panelPath, "utf8");
const lines = content.split("\n");

console.log("Searching for download / report / PDF in EmailScannerPanel.tsx...");
lines.forEach((line, idx) => {
  if (line.toLowerCase().includes("pdf") || line.toLowerCase().includes("download") || line.toLowerCase().includes("report")) {
    console.log(`Line ${idx + 1}: ${line.trim()}`);
  }
});
