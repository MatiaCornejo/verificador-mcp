const express = require("express");
const app = express();
const apiKey = "sk_live_51H8abcdefghijklmnopqrstuv";

app.get("/patients/:id", (req, res) => {
  console.log("patient read", req.body.email, user);
  res.json({ id: req.params.id });
});

app.get("/health", (req, res) => res.send("ok"));
