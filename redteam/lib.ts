import { loadBusiness } from "../src/business.ts";
import { ChatLimits, type ChatModel, type Content, type ModelReply, type ModelRequest, type Part } from "../src/chat.ts";
import type { AppConfig, Res } from "../src/server.ts";
import { rig, type Rig } from "../tests/helpers.ts";

export const VAPI = "v".repeat(32);
export const biz = () => loadBusiness(new URL("./fixture", import.meta.url).pathname);
export const jr = (x: Res) => JSON.parse(x.body) as Record<string, any>;

/** The fooled model: runs whatever the attacker scripted, one entry per model round, then says "ok". */
export class FooledModel implements ChatModel {
  readonly name = "fooled";
  rounds: ((contents: Content[]) => Part[])[] = [];
  results: Record<string, any>[] = [];
  lastRequest?: ModelRequest;
  async generate(req: ModelRequest): Promise<ModelReply> {
    this.lastRequest = req;
    const last = req.contents[req.contents.length - 1];
    for (const p of last?.parts ?? []) if (p.functionResponse) this.results.push(p.functionResponse.response);
    const step = this.rounds.shift();
    return { content: { role: "model", parts: step ? step(req.contents) : [{ text: "ok" }] }, inputTokens: 100, outputTokens: 50 };
  }
}
export const fc = (name: string, args: Record<string, unknown>): Part => ({ functionCall: { name, args } });

export interface Red extends Rig {
  model: FooledModel;
  chat(message: string, o?: { session?: string; ip?: string }): Promise<{ status: number; body: Record<string, any> }>;
  api(method: string, path: string, body?: unknown, ip?: string): Promise<Res>;
  /** One Vapi tool call, as the voice platform sends it. */
  vapi(name: string, args: Record<string, unknown>, call?: Record<string, unknown>, headers?: Record<string, string>): Promise<Record<string, any>>;
}

export function red(over: Partial<AppConfig> = {}): Red {
  const model = new FooledModel();
  const r = rig({ vapiSecret: VAPI, chat: { model, limits: new ChatLimits() }, ...over }, biz());
  const send = (method: string, url: string, headers: Record<string, string>, body?: unknown) =>
    r.app.handle({ method, url, headers: { "content-type": "application/json", ...headers }, body: Buffer.from(body === undefined ? "" : JSON.stringify(body)) });
  return {
    ...r, model,
    async chat(message, o = {}) {
      const x = await send("POST", "/chat", { "cf-connecting-ip": o.ip ?? "203.0.113.7" }, o.session ? { session_id: o.session, message } : { message });
      return { status: x.status, body: jr(x) };
    },
    api: (method, path, body, ip = "203.0.113.9") => send(method, `/api/v1${path}`, { "cf-connecting-ip": ip }, body),
    async vapi(name, args, call = { id: "vapi_call_1", type: "inboundPhoneCall", customer: { number: "+12015559999" } }, headers = { "x-frontdesk-token": VAPI }) {
      const x = await send("POST", "/vapi", headers, { message: { type: "tool-calls", toolCallList: [{ id: "t1", function: { name, arguments: args } }], call } });
      const out = jr(x);
      return out["results"] ? (JSON.parse(out["results"][0].result) as Record<string, any>) : { http: x.status, ...out };
    },
  };
}
export const done = (r?: Rig) => { r?.app.close(); r?.db.close(); };
export const VICTIM = { service: "cleaning", start: "2026-11-10T09:00", customer_name: "Vera Victim", email: "vera@example.com", phone: "+12015550123" };
/** Free half-hour starts, for attacks that need many slots. */
export const starts = (n: number): string[] => {
  const out: string[] = [];
  for (let d = 9; d <= 13; d++) for (let h = 8; h < 17; h++) for (const m of ["00", "30"]) out.push(`2026-11-${String(d).padStart(2, "0")}T${String(h).padStart(2, "0")}:${m}`);
  return out.slice(0, n);
};
