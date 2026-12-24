import { describe, expect, it } from "vitest";
import { KEY_PARTS, keyValue } from "../keyValue";

describe("the value stored for a key (#140)", () => {
  it("joins the parts of a multi-part key the way the scan stages split them", () => {
    expect(keyValue("cloud_aws", [" AKIAEXAMPLE ", "s3cret"])).toEqual({ value: "AKIAEXAMPLE:s3cret" });
    expect(keyValue("cloud_azure", ["t", "c", "s", "sub"])).toEqual({ value: "t:c:s:sub" });
  });

  it("refuses a ':' inside a part, which would shift the others", () => {
    expect(keyValue("cloud_azure", ["t", "c", "se:cret", "sub"])).toHaveProperty("error");
  });

  it("stores service-account JSON on one line and refuses anything else", () => {
    expect(keyValue("cloud_gcp", ['{\n  "type": "service_account"\n}'])).toEqual({ value: '{"type":"service_account"}' });
    expect(keyValue("cloud_gcp", ["not json"])).toHaveProperty("error");
  });

  it("takes one Censys token and refuses the old ID and secret (#406)", () => {
    expect(KEY_PARTS.censys).toBeUndefined();
    expect(keyValue("censys", [" censys_abc "])).toEqual({ value: "censys_abc" });
    expect(keyValue("censys", ["id:secret"])).toHaveProperty("error");
  });

  it("passes a single key through, trimmed", () => {
    expect(keyValue("shodan", ["  abc  "])).toEqual({ value: "abc" });
  });
});
