import { formatLogValue } from "../logging";

describe("formatLogValue", () => {
  it("redacts sensitive keys in objects", () => {
    expect(
      formatLogValue({
        token: "abc123",
        nested: { password: "hunter2" },
        count: 7,
      }),
    ).toBe(
      JSON.stringify({
        token: "[redacted]",
        nested: { password: "[redacted]" },
        count: 7,
      }),
    );
  });

  it("redacts inline secret-like text in strings", () => {
    expect(formatLogValue("apiKey=abc123 password:sekret")).toBe(
      "apiKey=[redacted] password=[redacted]",
    );
  });

  it("redacts secret-like text in error messages", () => {
    expect(
      formatLogValue(new Error("failed with token=abc123 and seed:xyz")),
    ).toBe("Error: failed with token=[redacted] and seed=[redacted]");
  });
});
