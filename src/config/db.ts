import mongoose from "mongoose";

const connectToDB = async () => {
  try {
    await mongoose.connect(process.env.MONGO_URI!);
    console.log("mongodb connection is successfully established");
  } catch (err) {
    console.log("Mongodb connection error!");
    process.exit(1);
  }
};

export default connectToDB;
