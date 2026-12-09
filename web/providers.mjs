/**
 * LLM provider request and response shapes for the bring-your-own-key gate. Kept in step with
 * `cli/src/llm.rs`.
 */

/** Undated model names: a dated one can be mistaken for a private date in the data. */
export const PROVIDER_DEFAULTS = {
  openai: {
    model: "gpt-6-luna",
    endpoint: "https://api.openai.com/v1/chat/completions",
  },
  anthropic: {
    model: "claude-opus-5-5",
    endpoint: "https://api.anthropic.com/v1/messages",
  },
  gemini: {
    model: "gemini-3.8-flash",
    endpoint: "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent",
  },
  custom: {
    model: "local-model",
    endpoint: "http://127.0.0.1:11434/v1/chat/completions",
  },
};

/** Output limit for Claude, which also has to cover its thinking. */
const ANTHROPIC_MAX_TOKENS = 16_384;

/** OpenAI's reasoning families (`o1`, `o3`, ..., `gpt-5` and later) reject `temperature`. */
export function isOpenAiReasoningModel(model) {
  const base = model.toLowerCase().split("/").pop() || "";
  const gpt = /^gpt-(\d+)/.exec(base);
  return /^o\d/.test(base) || (gpt !== null && Number(gpt[1]) >= 5);
}

/** `model` comes first in the body: `inspect_outbound` in `wasm/src/main.rs` relies on it. */
export function buildProviderRequest(provider, model, systemPrompt, userPrompt) {
  if (provider === "anthropic") {
    return {
      model,
      max_tokens: ANTHROPIC_MAX_TOKENS,
      system: systemPrompt,
      messages: [{ role: "user", content: userPrompt }],
    };
  }
  if (provider === "gemini") {
    return {
      systemInstruction: { parts: [{ text: systemPrompt }] },
      contents: [{ role: "user", parts: [{ text: userPrompt }] }],
    };
  }
  return {
    model,
    ...(isOpenAiReasoningModel(model) ? {} : { temperature: 0 }),
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: userPrompt },
    ],
  };
}

export function buildProviderHeaders(provider, apiKey) {
  const headers = { "Content-Type": "application/json" };
  if (provider === "anthropic") {
    headers["x-api-key"] = apiKey;
    headers["anthropic-version"] = "2023-06-01";
    headers["anthropic-dangerous-direct-browser-access"] = "true";
  } else if (provider === "gemini") {
    headers["x-goog-api-key"] = apiKey;
  } else if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }
  return headers;
}

/** Reasons to stop that leave an answer incomplete, as the providers name them. */
const STOPPED_EARLY = new Set([
  "length", "content_filter", "refusal", "max_tokens", "model_context_window_exceeded", "MAX_TOKENS",
  "SAFETY", "RECITATION", "PROHIBITED_CONTENT", "SPII",
]);

/** Text of a provider's answer. Throws when the answer was cut off or refused. */
export function extractProviderText(provider, json) {
  const reason = json.stop_reason ?? json.choices?.[0]?.finish_reason ?? json.candidates?.[0]?.finishReason;
  if (STOPPED_EARLY.has(reason)) {
    throw new Error(
      `The model stopped early (${reason}). Rephrase or simplify the question, or try another model.`,
    );
  }
  if (provider === "anthropic") {
    return (json.content || [])
      .filter((b) => b.type === "text")
      .map((b) => b.text)
      .join("\n");
  }
  if (provider === "gemini") {
    return (json.candidates?.[0]?.content?.parts || []).map((p) => p.text || "").join("\n");
  }
  const content = json.choices?.[0]?.message?.content;
  if (Array.isArray(content)) return content.map((p) => p.text || "").join("\n");
  return typeof content === "string" ? content : "";
}
