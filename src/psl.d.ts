declare module "psl" {
  export interface ParsedDomain {
    input: string;
    tld: string | null;
    sld: string | null;
    domain: string | null;
    subdomain: string | null;
    listed: boolean;
  }
  export interface ParseError {
    input: string;
    error: { message: string; code: string };
  }
  export function parse(domain: string): ParsedDomain | ParseError;
  const psl: { parse: typeof parse };
  export default psl;
}
