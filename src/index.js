<<<<<<< HEAD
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
=======
import connectDB from "./db/connect.js"
import dotenv from 'dotenv'
import app from './app.js'

dotenv.config({ path: './.env' })

connectDB().then(() => {
    app.listen(process.env.PORT || 8000, () => {
        console.log(`⚙️ Server is running at port : ${process.env.PORT}`);
    })
})
.catch((err) => {
    console.log("MONGO db connection failed !!! ", err);
})
>>>>>>> 7dd1520bba9d14f1fae883d9709889040ced953c
