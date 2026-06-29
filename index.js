const express = require("express");
const crypto = require("crypto");
require("dotenv").config();

const PORT = parseInt(process.env.PORT, 10) || 3000;
const FORWARD_TO = process.env.FORWARD_TO;
const NOMBA_WEBHOOK_SIGNING_KEY = process.env.NOMBA_WEBHOOK_SIGNING_KEY;

if (!FORWARD_TO) {
  console.error(
    "Missing FORWARD_TO environment variable. Set FORWARD_TO to the endpoint where notifications should be forwarded.",
  );
  process.exit(1);
}

const app = express();

function saveRawBody(req, res, buf) {
  if (buf && buf.length) {
    req.rawBody = buf;
  }
}

app.use(express.json({ verify: saveRawBody, limit: "2mb" }));

function normalizeSignature(signature) {
  if (!signature) {
    return null;
  }
  if (typeof signature !== "string") {
    return null;
  }
  return signature.trim();
}

function computeSignature(bodyBuffer) {
  return crypto
    .createHmac("sha256", NOMBA_WEBHOOK_SIGNING_KEY)
    .update(bodyBuffer)
    .digest("hex");
}

function verifySignature(signature, bodyBuffer) {
  const expected = computeSignature(bodyBuffer);
  const normalized = normalizeSignature(signature);
  if (!normalized) {
    return false;
  }

  if (normalized === expected) {
    return true;
  }
  if (normalized === `sha256=${expected}`) {
    return true;
  }
  return false;
}

app.post("/", async (req, res) => {
  const signatureHeader = req.header("nomba-signature");

  if (!req.rawBody) {
    return res.status(400).json({ error: "Request body is required." });
  }

  if (!verifySignature(signatureHeader, req.rawBody)) {
    return res
      .status(401)
      .json({ error: "Invalid or missing nomba-signature header." });
  }

  try {
    const forwardResponse = await fetch(FORWARD_TO, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-By": "nomba-webhook",
      },
      body: req.rawBody,
    });

    const responseText = await forwardResponse.text();

    if (!forwardResponse.ok) {
      console.error("Forwarding failed", {
        status: forwardResponse.status,
        statusText: forwardResponse.statusText,
        body: responseText,
      });
      return res.status(502).json({
        error: "Failed to forward webhook notification.",
        forwardStatus: forwardResponse.status,
        forwardResponse: responseText,
      });
    }

    return res.status(200).json({
      message: "Webhook received and forwarded successfully.",
      forwardedTo: FORWARD_TO,
      forwardStatus: forwardResponse.status,
    });
  } catch (error) {
    console.error("Error forwarding webhook notification", error);
    return res
      .status(502)
      .json({
        error: "Unable to forward notification.",
        details: error.message,
      });
  }
});

app.use((err, req, res, next) => {
  console.error("Unhandled error", err);
  if (res.headersSent) {
    return next(err);
  }
  res.status(500).json({ error: "Internal server error." });
});

app.listen(PORT, () => {
  console.log(
    `Webhook listener started on port ${PORT} and forwarding notifications to ${FORWARD_TO}`,
  );
});
