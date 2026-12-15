const express = require("express");
const { requireAuth } = require("./auth");
const app = express();

app.get("/patients/:id", requireAuth, (req, res) => {
  console.log("patient read", req.params.id);
  res.json({ id: req.params.id });
});

app.get("/health", (req, res) => res.send("ok"));
