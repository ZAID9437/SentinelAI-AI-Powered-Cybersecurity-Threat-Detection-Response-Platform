const fs = require("fs");
const path = require("path");

const serverPath = path.join(__dirname, "../backend/server.js");
const content = fs.readFileSync(serverPath, "utf8");
const lines = content.split("\n");

console.log("Searching for PDFKit/PDF generation code in server.js...");
lines.forEach((line, idx) => {
  if (line.toLowerCase().includes("pdfdocument") || line.toLowerCase().includes("pdfkit") || line.toLowerCase().includes("res.setHeader(\"content-type\", \"application/pdf\")") || line.toLowerCase().includes("res.setHeader('content-type', 'application/pdf')")) {
    console.log(`Line ${idx + 1}: ${line.trim()}`);
  }
});
