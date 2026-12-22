import express from "express";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import cors from "cors";
import { createRemoteJWKSet, jwtVerify } from "jose";

const app = express();
app.use(cors());
app.use(express.json());

const port = process.env.PORT || 8000;


let productCollection;

// ---------------- MongoDB Connection ----------------

if (!process.env.MONGODB_URI) {
  throw new Error("MONGODB_URI environment variable is not set");
}
let client = new MongoClient(process.env.MONGODB_URI);
let dbPromise = null;
async function getDb() {
  if (client.s?.hasBeenClosed) {
    client = new MongoClient(process.env.MONGODB_URI);
    dbPromise = null;
  }
  if (!dbPromise) {
    dbPromise = client.connect().then(async (c) => {
      const db = c.db("ReSell");
      await Promise.all([
        db.collection("products").createIndex({createdAt: -1 }),

      ]).catch((e) => console.error("index creation:", e.message));
      return db;
    }).catch((err) => {
      dbPromise = null;
      throw err;
    });
  }
  return dbPromise;
}
export async function connectToMongoDB() {
  await getDb();
  console.log("Connected to MongoDB");
  return client;
}

// ---------------- JWT Middleware ----------------

const verifyToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).send({
      msg: "Unauthorized!",
    });
  }

  const token = authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).send({
      msg: "Unauthorized!",
    });
  }

  const JWKS = createRemoteJWKSet(
    new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
  );

  try {
    const { payload } = await jwtVerify(token, JWKS);

    req.user = payload;
    next();
  } catch (error) {
    return res.status(401).send({
      msg: "Invalid or expired token!",
    });
  }
};

// ---------------- Admin Middleware ----------------

const verifyAdmin = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).send({
      msg: "Unauthorized!",
    });
  }

  const token = authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).send({
      msg: "Unauthorized!",
    });
  }

  const JWKS = createRemoteJWKSet(
    new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
  );

  try {
    const { payload } = await jwtVerify(token, JWKS);

    if (payload.role !== "admin") {
      return res.status(403).send({
        msg: "আপনি অ্যাডমিন নন! এই কাজটি করার অনুমতি আপনার নেই।",
      });
    }

    req.user = payload;
    next();
  } catch (error) {
    return res.status(401).send({
      msg: "Invalid or expired token!",
    });
  }
};

// ---------------- Routes ----------------

// Home Route

app.get("/", (req, res) => {
  res.send("Hello World from PH..");
});

// ---------------- Create Product ----------------

app.post("/products", async (req, res) => {
  try {
    const productData = {
      ...req.body,
      createdAt: new Date(),
    };

    const result = await productCollection.insertOne(productData);

    res.status(201).send(result);
  } catch (err) {
    res.status(500).send({
      message: "Failed to create product",
      error: err.message,
    });
  }
});

// ---------------- Get All Products ----------------

app.get("/products", async (req, res) => {
  try {
    const products = await productCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();

    res.send(products);
  } catch (err) {
    res.status(500).send({
      message: "Failed to fetch products",
      error: err.message,
    });
  }
});

// ---------------- Get Single Product ----------------

app.get("/products/:id", async (req, res) => {
  try {
    const id = req.params.id;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({
        message: "Invalid Product ID",
      });
    }

    const product = await productCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!product) {
      return res.status(404).send({
        message: "Product not found",
      });
    }

    res.send(product);
  } catch (err) {
    res.status(500).send({
      message: "Failed to fetch product",
      error: err.message,
    });
  }
});

// ---------------- Update Product ----------------

app.put("/products/:id", verifyToken, async (req, res) => {
  try {
    const id = req.params.id;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({
        message: "Invalid Product ID",
      });
    }

    const result = await productCollection.updateOne(
      {
        _id: new ObjectId(id),
      },
      {
        $set: req.body,
      },
    );

    if (result.matchedCount === 0) {
      return res.status(404).send({
        message: "Product not found",
      });
    }

    res.send({
      success: true,
      message: "Product updated successfully",
      result,
    });
  } catch (err) {
    res.status(500).send({
      message: "Failed to update product",
      error: err.message,
    });
  }
});

// ---------------- Delete Product ----------------

app.delete("/products/:id", verifyAdmin, async (req, res) => {
  try {
    const id = req.params.id;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({
        message: "Invalid Product ID",
      });
    }

    const result = await productCollection.deleteOne({
      _id: new ObjectId(id),
    });

    if (result.deletedCount === 0) {
      return res.status(404).send({
        message: "Product not found",
      });
    }

    res.send({
      success: true,
      message: "Product deleted successfully",
      result,
    });
  } catch (err) {
    res.status(500).send({
      message: "Failed to delete product",
      error: err.message,
    });
  }
});

// ---------------- Vercel Deployment ----------------

if (process.env.NODE_ENV !== "production") {
  app.listen(port, () => {
    console.log(`Server is running on port ${port}`);
  });
}

export default app;