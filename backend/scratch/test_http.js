const http = require("http");

function testEndpoint(name, url) {
  return new Promise((resolve) => {
    console.log(`Testing ${name} at ${url}...`);
    const req = http.get(url, (res) => {
      console.log(`✅ ${name} responded with status: ${res.statusCode}`);
      resolve(true);
    });
    
    req.on("error", (err) => {
      console.error(`❌ ${name} failed to respond. Error: ${err.message}`);
      resolve(false);
    });
    
    req.setTimeout(5000, () => {
      console.error(`❌ ${name} timed out.`);
      req.destroy();
      resolve(false);
    });
  });
}

async function run() {
  const fe = await testEndpoint("React/Vite Frontend", "http://localhost:3000");
  const be = await testEndpoint("Express Backend", "http://localhost:8000");
  const ai = await testEndpoint("FastAPI AI Microservice", "http://localhost:8001");
  
  if (fe && be && ai) {
    console.log("\n🎉 All 3 services are fully operational and responding to HTTP requests!");
  } else {
    console.warn("\n⚠️ Some services did not respond as expected. Please check logs.");
  }
}

run();
