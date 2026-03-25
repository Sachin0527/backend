import connectDB from "./db/index.js";
import dotenv from "dotenv"; 
import app from "./app.js";   

dotenv.config({ path: "./.env" });

connectDB().then(() => {
  const PORT = process.env.PORT || 5000;
  app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
  });
  app.on("error", (error) => {
    console.error("Server error:", error);
    throw error; // Rethrow the error to be caught by the outer catch block
  });   
}).catch((error) => {
  console.error("Failed to connect to the database:", error);
});