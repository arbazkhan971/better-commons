const SENSITIVE_KEY_PATTERN =
  /secret|token|password|private[_-]?key|api[_-]?key|authorization|credential|session|cookie|mnemonic|seed/i;

const SENSITIVE_VALUE_PATTERN =
  /(secret|token|password|private[_-]?key|api[_-]?key|authorization|credential|session|cookie|mnemonic|seed)\s*[:=]\s*([^\s,;]+)/gi;

function redactText(input: string) {
  return input.replace(
    SENSITIVE_VALUE_PATTERN,
    (_match, key: string) => `${key}=[redacted]`,
  );
}

function sanitizeValue(value: unknown, seen: WeakSet<object>): unknown {
  if (typeof value === "string") {
    return redactText(value);
  }

  if (value === null || value === undefined) {
    return value;
  }

  if (
    typeof value === "number" ||
    typeof value === "boolean" ||
    typeof value === "bigint"
  ) {
    return value;
  }

  if (typeof value === "symbol" || typeof value === "function") {
    return String(value);
  }

  if (value instanceof Error) {
    return {
      name: value.name,
      message: redactText(value.message),
    };
  }

  if (value !== null && typeof value === "object") {
    const objectValue = value as Record<string, unknown>;

    if (seen.has(objectValue)) {
      return "[Circular]";
    }

    seen.add(objectValue);

    if (Array.isArray(objectValue)) {
      return objectValue.map((entry) => sanitizeValue(entry, seen));
    }

    return Object.fromEntries(
      Object.entries(objectValue).map(([key, entry]) => [
        key,
        SENSITIVE_KEY_PATTERN.test(key)
          ? "[redacted]"
          : sanitizeValue(entry, seen),
      ]),
    );
  }

  return String(value);
}

export function formatLogValue(value: unknown): string {
  if (typeof value === "string") {
    return redactText(value);
  }

  if (value instanceof Error) {
    return redactText(`${value.name}: ${value.message}`);
  }

  try {
    return JSON.stringify(sanitizeValue(value, new WeakSet()));
  } catch {
    return "[unserializable log value]";
  }
}
