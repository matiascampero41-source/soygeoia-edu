import "dotenv/config";
import express, { type Request, type Response, type NextFunction } from "express";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { GoogleGenAI, Type } from "@google/genai";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const isProduction = process.env.NODE_ENV === "production";

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(express.json({ limit: "256kb" }));

const PORT = Number(process.env.PORT) || 3000;

const PRODUCTION_CSP = [
  "default-src 'self'",
  "script-src 'self' https://apis.google.com https://www.gstatic.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: blob: https://images.unsplash.com https://uco36.wordpress.com https://*.wp.com https://lh3.googleusercontent.com",
  "connect-src 'self' https://geonexo-topaz.vercel.app https://zingy-fairy-df07e7.netlify.app https://wa.me https://*.googleapis.com wss://*.googleapis.com https://firebase.googleapis.com https://*.firebaseio.com https://*.firebaseapp.com wss://*.firebaseio.com https://*.gstatic.com",
  "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com https://apis.google.com https://heyzine.com",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

const DEV_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://apis.google.com https://www.gstatic.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: blob: https://images.unsplash.com https://uco36.wordpress.com https://*.wp.com https://lh3.googleusercontent.com",
  "connect-src 'self' https://geonexo-topaz.vercel.app https://zingy-fairy-df07e7.netlify.app https://wa.me https://*.googleapis.com wss://*.googleapis.com https://firebase.googleapis.com https://*.firebaseio.com https://*.firebaseapp.com wss://*.firebaseio.com https://*.gstatic.com ws: wss:",
  "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com https://apis.google.com https://heyzine.com",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

// Cabeceras HTTP de seguridad equilibradas y no intrusivas
app.use((_req: Request, res: Response, next: NextFunction) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  if (isProduction) {
    res.setHeader("X-Frame-Options", "SAMEORIGIN");
  }
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Content-Security-Policy", isProduction ? PRODUCTION_CSP : DEV_CSP);
  next();
});

// Sanitización estricta contra XSS, etiquetas HTML y caracteres de control
const HTML_TAG_RE = /<[^>]*>/g;
const ANGLE_BRACKETS_RE = /[<>]/g;
const DANGEROUS_PROTOCOL_RE = /\b(?:javascript|vbscript|data):/gi;

function sanitizeServerText(
  value: unknown,
  maxLength: number,
  allowNewlines = false
): string {
  if (typeof value !== "string") return "";

  let cleaned = value
    .replace(HTML_TAG_RE, "")
    .replace(ANGLE_BRACKETS_RE, "")
    .replace(DANGEROUS_PROTOCOL_RE, "");

  if (allowNewlines) {
    cleaned = cleaned.replace(/[\u0000-\u0009\u000B\u000C\u000E-\u001F\u007F]/g, "");
    cleaned = cleaned.replace(/\r\n/g, "\n").replace(/\n{3,}/g, "\n\n");
  } else {
    cleaned = cleaned.replace(/[\u0000-\u001F\u007F]/g, " ");
    cleaned = cleaned.replace(/\s+/g, " ");
  }

  return cleaned.trim().slice(0, maxLength);
}

function isValidServerEmail(email: string): boolean {
  if (email.length < 5 || email.length > 120) return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
}

// Rate limiter por IP en memoria con ventana deslizante (sin dependencias externas)
function createIpRateLimiter(options: {
  windowMs: number;
  maxRequests: number;
  message: string;
}) {
  const buckets = new Map<string, number[]>();

  return (req: Request, res: Response, next: NextFunction) => {
    const clientIp =
      (typeof req.ip === "string" && req.ip) ||
      req.socket?.remoteAddress ||
      "unknown";
    const now = Date.now();
    const recent = (buckets.get(clientIp) || []).filter(
      (ts) => now - ts < options.windowMs
    );

    if (recent.length >= options.maxRequests) {
      res.status(429).json({ error: options.message });
      return;
    }

    recent.push(now);
    buckets.set(clientIp, recent);

    if (buckets.size > 1000) {
      for (const [ip, timestamps] of buckets.entries()) {
        if (timestamps.every((ts) => now - ts >= options.windowMs)) {
          buckets.delete(ip);
        }
      }
    }

    next();
  };
}

const formRateLimiter = createIpRateLimiter({
  windowMs: 10 * 60 * 1000,
  maxRequests: 5,
  message:
    "Alcanzaste el límite temporal de envíos (5 cada 10 minutos). Esperá unos minutos antes de volver a intentarlo.",
});

const geonexoRateLimiter = createIpRateLimiter({
  windowMs: 10 * 60 * 1000,
  maxRequests: 20,
  message:
    "Se realizaron demasiadas consultas en un período breve. Esperá unos minutos para continuar explorando con Nuri.",
});

const estudioMapiRateLimiter = createIpRateLimiter({
  windowMs: 10 * 60 * 1000,
  maxRequests: 15,
  message:
    "Alcanzaste el límite temporal de creaciones en Estudio Mapi. Esperá unos minutos antes de volver a intentarlo.",
});

// Cola privada de moderación editorial (nunca expuesta públicamente sin revisión del equipo SOY GEOIA.EDU)
type SubmissionChannel = "comunidad" | "crear" | "cursos" | "revista";

interface ModeratedSubmission {
  id: string;
  channel: SubmissionChannel;
  status: "PENDIENTE_REVISION";
  receivedAt: string;
  payload: Record<string, string>;
}

const MODERATION_QUEUE: ModeratedSubmission[] = [];

app.post("/api/submissions", formRateLimiter, (req: Request, res: Response) => {
  const body = req.body as Record<string, unknown> | undefined;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    res.status(400).json({ error: "Formato de solicitud inválido." });
    return;
  }

  // Honeypot invisible: si un bot completa el campo oculto, descartar silenciosamente
  const honeypot = sanitizeServerText(body.websiteConfirm, 120);
  if (honeypot.length > 0) {
    res.status(200).json({
      ok: true,
      moderated: true,
      status: "EN REVISIÓN EDITORIAL",
    });
    return;
  }

  const rawChannel = sanitizeServerText(body.channel, 24);
  if (
    rawChannel !== "comunidad" &&
    rawChannel !== "crear" &&
    rawChannel !== "cursos" &&
    rawChannel !== "revista"
  ) {
    res.status(400).json({ error: "Canal de envío no válido." });
    return;
  }

  let sanitizedPayload: Record<string, string> = {};

  if (rawChannel === "comunidad") {
    const author = sanitizeServerText(body.author, 80);
    const institution = sanitizeServerText(body.institution, 100) || "Comunidad SOY GEOIA.EDU";
    const entryType = sanitizeServerText(body.entryType, 40) || "Producción";
    const title = sanitizeServerText(body.title, 120);
    const excerpt = sanitizeServerText(body.excerpt, 1500, true);

    if (author.length < 2 || title.length < 3 || excerpt.length < 10) {
      res.status(400).json({
        error: "Completá nombre, título (mín. 3 caracteres) y desarrollo (mín. 10 caracteres).",
      });
      return;
    }
    sanitizedPayload = { author, institution, entryType, title, excerpt };
  } else if (rawChannel === "crear") {
    const author = sanitizeServerText(body.author, 80);
    const category = sanitizeServerText(body.category, 60);
    const title = sanitizeServerText(body.title, 120);
    const description = sanitizeServerText(body.description, 1500, true);

    if (author.length < 2 || title.length < 3 || description.length < 10) {
      res.status(400).json({
        error: "Completá nombre, título (mín. 3 caracteres) y descripción (mín. 10 caracteres).",
      });
      return;
    }
    sanitizedPayload = { author, category, title, description };
  } else if (rawChannel === "cursos") {
    const name = sanitizeServerText(body.name, 80);
    const email = sanitizeServerText(body.email, 120);
    const interestArea = sanitizeServerText(body.interestArea, 120);
    const role = sanitizeServerText(body.role, 80);

    if (name.length < 2 || !isValidServerEmail(email)) {
      res.status(400).json({
        error: "Ingresá un nombre válido y un correo electrónico correcto.",
      });
      return;
    }
    sanitizedPayload = { name, email, interestArea, role };
  } else if (rawChannel === "revista") {
    const name = sanitizeServerText(body.name, 80);
    const contact = sanitizeServerText(body.contact, 120);
    const message = sanitizeServerText(body.message, 800, true);

    if (name.length < 2 || contact.length < 4 || message.length < 8) {
      res.status(400).json({
        error: "Completá tu nombre, un medio de contacto y tu consulta para Aula Sin Fronteras.",
      });
      return;
    }
    sanitizedPayload = { name, contact, message };
  }

  const record: ModeratedSubmission = {
    id: `mod-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    channel: rawChannel,
    status: "PENDIENTE_REVISION",
    receivedAt: new Date().toISOString(),
    payload: sanitizedPayload,
  };

  MODERATION_QUEUE.unshift(record);
  if (MODERATION_QUEUE.length > 500) {
    MODERATION_QUEUE.length = 500;
  }

  res.status(201).json({
    ok: true,
    moderated: true,
    id: record.id,
    status: "EN REVISIÓN EDITORIAL",
    payload: sanitizedPayload,
  });
});

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === "MY_GEMINI_API_KEY") {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

type GeoNexoMode = "charla" | "juntos" | "mostrame" | "cuenta";

const MODE_INSTRUCTIONS: Record<GeoNexoMode, string> = {
  charla:
    "Modo 'Charla abierta': adoptá una conversación cercana, curiosa y rigurosa para ordenar ideas iniciales sobre el territorio o conflicto planteado, abriendo preguntas fértiles sin cerrar la interpretación.",
  juntos:
    "Modo 'Hagámoslo juntos': co-diseñá paso a paso junto al usuario una secuencia de análisis o actividad didáctica, proponiendo qué mirar primero en el mapa, qué actores relevar y qué contrastes armar.",
  mostrame:
    "Modo 'Mostrame cómo se hace': ofrecé una demostración metodológica transparente, explicando cómo articular escalas, tensiones sociales, ambiente y fuentes reales sin simplificaciones.",
  cuenta:
    "Modo 'Por mi cuenta': brindá una estructura breve y disparadores concretos (preguntas guía y tipos de fuentes a verificar) para que el usuario investigue con plena autonomía y criterio propio.",
};

app.post("/api/geonexo/analyze", geonexoRateLimiter, async (req, res) => {
  try {
    const body = req.body as {
      query?: unknown;
      mode?: unknown;
      scale?: unknown;
    };

    const cleanQuery = sanitizeServerText(body?.query, 600, true);
    const cleanScale = sanitizeServerText(body?.scale, 120);
    const rawMode = sanitizeServerText(body?.mode, 20) as GeoNexoMode;

    if (cleanQuery.length < 4) {
      res.status(400).json({
        error:
          "Ingresá una pregunta, territorio o problemática geográfica (entre 4 y 600 caracteres).",
      });
      return;
    }

    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error:
          "El entorno GeoNexo requiere una clave GEMINI_API_KEY activa en Settings > Secrets para ejecutar análisis en tiempo real.",
      });
      return;
    }

    const activeMode: GeoNexoMode =
      rawMode && rawMode in MODE_INSTRUCTIONS ? rawMode : "charla";
    const scaleContext = cleanScale
      ? `Escala o recorte prioritario: ${cleanScale}.`
      : "Enfoque multiescalar (local, regional, global).";

    const response = await ai.models.generateContent({
      model: "gemini-4-hydrogen",
      contents: `Consulta del usuario para Nuri en GeoNexo (SOY GEOIA.EDU · Laboratorio de Geografía):\n"${cleanQuery}"\n\n${scaleContext}\nModo elegido: ${activeMode}.`,
      config: {
        systemInstruction: `Sos Nuri, la guía de inteligencia artificial de GeoNexo dentro de SOY GEOIA.EDU · Laboratorio de Geografía (proyecto educativo y académico nacido del encuentro entre estudiantes y docentes del Profesorado de Geografía).
Hablás siempre en español argentino con voseo natural (explorá, mirá, compará, pensá), con tono cálido, curioso, claro y académicamente riguroso. Evitá respuestas infantiles, lugares comunes escolares o tono corporativo.
Nunca inventes datos estadísticos exactos ni nombres de autores o publicaciones inexistentes; cuando sugieras fuentes, indicá tipos de documentos, organismos o enfoques reales para verificar.
${MODE_INSTRUCTIONS[activeMode]}`,
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            titulo: {
              type: Type.STRING,
              description: "Título analítico breve y sugerente del recorte territorial.",
            },
            sintesis: {
              type: Type.STRING,
              description:
                "Síntesis interpretativa de 2 a 4 oraciones con la voz de Nuri y rigor geográfico.",
            },
            actores: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: "Entre 3 y 5 actores territoriales clave y su rol o tensión.",
            },
            escalas: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description:
                "Entre 2 y 4 escalas de análisis espacial conectadas (local, cuenca, nacional, global).",
            },
            preguntasDisparadoras: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: "3 preguntas problematizadoras para investigar o trabajar en el aula.",
            },
            fuentesSugeridas: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description:
                "3 tipos de fuentes o cartografías reales recomendadas para contrastar el análisis.",
            },
            orientacionDidactica: {
              type: Type.STRING,
              description:
                "Propuesta concreta de trabajo según el modo elegido (charla, juntos, mostrame o cuenta).",
            },
          },
          required: [
            "titulo",
            "sintesis",
            "actores",
            "escalas",
            "preguntasDisparadoras",
            "fuentesSugeridas",
            "orientacionDidactica",
          ],
        },
      },
    });

    const rawText = (response.text ?? "").trim();
    if (!rawText) {
      res.status(502).json({
        error: "Nuri no devolvió contenido legible. Intentá reformular la consulta territorial.",
      });
      return;
    }

    const parsed = JSON.parse(rawText);
    res.json({ result: parsed });
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    const status =
      message.includes("API_KEY_INVALID") || message.includes("PERMISSION_DENIED")
        ? 403
        : message.includes("RESOURCE_EXHAUSTED")
          ? 429
          : 500;
    const safeClientMessage =
      status === 403
        ? "Credencial del servicio no autorizada en el entorno del servidor."
        : status === 429
          ? "El servicio alcanzó temporalmente su cuota de consultas. Intentá nuevamente en unos minutos."
          : "No pudimos completar el análisis en GeoNexo en este momento.";
    res.status(status).json({ error: safeClientMessage });
  }
});

type EstudioImageStyle =
  | "Editorial de lujo"
  | "Fotografía aérea"
  | "Ilustración cartográfica"
  | "Acuarela naturalista";

const ESTUDIO_STYLE_DIRECTIVES: Record<EstudioImageStyle, string> = {
  "Editorial de lujo":
    "refined European luxury editorial magazine art direction, warm ivory (#FAF8F5) and muted antique gold (#C5A467) tonal harmony, natural directional lighting, high-craft fine-art composition, zero text overlays or watermarks",
  "Fotografía aérea":
    "high-altitude aerial drone photography of Earth terrain, crisp geological textures, muted organic earth and deep teal tones, soft golden-hour sidelighting, museum-grade documentary clarity, zero text overlays",
  "Ilustración cartográfica":
    "fine-line archival cartographic illustration on textured warm parchment paper, delicate compass rose accents in antique brass (#C5A467) and charcoal ink, subtle bathymetric contours and topography, clean editorial plate aesthetic, zero illegible text",
  "Acuarela naturalista":
    "delicate naturalist field-journal watercolor and fine ink wash on cold-press cotton paper, translucent washes of sage, ochre, petrol blue, and warm sepia, soft luminous atmosphere, museum print quality, zero text overlays",
};

const VALID_ASPECT_RATIOS = new Set(["1:1", "16:9", "4:5"]);

app.post("/api/estudio-mapi/image", estudioMapiRateLimiter, async (req, res) => {
  try {
    const body = req.body as {
      prompt?: unknown;
      style?: unknown;
      aspectRatio?: unknown;
    };

    const cleanPrompt = sanitizeServerText(body?.prompt, 480, false);
    const rawStyle = sanitizeServerText(body?.style, 48) as EstudioImageStyle;
    const rawAspect = sanitizeServerText(body?.aspectRatio, 8);

    if (cleanPrompt.length < 4) {
      res.status(400).json({
        error: "Describí la imagen o lámina que querés crear (mínimo 4 caracteres).",
        fallback: false,
      });
      return;
    }

    const activeStyle: EstudioImageStyle =
      rawStyle && rawStyle in ESTUDIO_STYLE_DIRECTIVES ? rawStyle : "Editorial de lujo";
    const activeAspect = VALID_ASPECT_RATIOS.has(rawAspect) ? rawAspect : "1:1";

    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error:
          "La generación directa de imágenes aún no está activa en este entorno. Te preparamos los prompts optimizados en español e inglés y una vista previa estética de referencia.",
        code: "API_KEY_MISSING",
        fallback: true,
      });
      return;
    }

    const composedPrompt = `${cleanPrompt}. Style direction: ${ESTUDIO_STYLE_DIRECTIVES[activeStyle]}. Designed as an educational geography editorial plate for Aula Sin Fronteras.`;

    const interaction = await ai.interactions.create({
      model: "gemini-3.1-flash-lite-image",
      input: composedPrompt,
      response_format: {
        type: "image",
        aspect_ratio: activeAspect as "1:1" | "16:9" | "4:5",
      },
      store: false,
    });

    const img = interaction.output_image;
    if (!img?.data) {
      res.status(502).json({
        error:
          "El motor visual no devolvió una imagen en este intento. Podés copiar el prompt optimizado o volver a probar.",
        code: "EMPTY_IMAGE_OUTPUT",
        fallback: true,
      });
      return;
    }

    const mimeType =
      img.mime_type === "image/jpeg" || img.mime_type === "image/webp"
        ? img.mime_type
        : "image/png";

    res.json({
      imageUrl: `data:${mimeType};base64,${img.data}`,
      mimeType,
      style: activeStyle,
      aspectRatio: activeAspect,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    const status =
      message.includes("API_KEY_INVALID") ||
      message.includes("PERMISSION_DENIED") ||
      message.includes("403")
        ? 403
        : message.includes("RESOURCE_EXHAUSTED") || message.includes("429")
          ? 429
          : 500;
    const code =
      status === 403
        ? "KEY_NOT_AUTHORIZED"
        : status === 429
          ? "QUOTA_EXCEEDED"
          : "IMAGE_GENERATION_FAILED";
    const safeClientMessage =
      status === 403
        ? "La generación directa de imágenes requiere una clave con permisos activos. Mientras tanto, podés copiar el prompt optimizado."
        : status === 429
          ? "Se alcanzó temporalmente el límite del servicio visual. Te dejamos el prompt optimizado listo para usar."
          : "No fue posible generar la imagen en este momento. Te dejamos el prompt optimizado listo para copiar.";
    res.status(status).json({ error: safeClientMessage, code, fallback: true });
  }
});

async function startServer() {
  if (!isProduction) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, "dist");
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get("*", (_req, res) => {
        res.sendFile(path.join(distPath, "index.html"));
      });
    }
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`SOY GEOIA.EDU · Laboratorio de Geografía activo en http://0.0.0.0:${PORT}`);
  });
}

startServer();
