// Deterministic stand-in for the Workers AI binding, used ONLY by the local test suite (wrangler.test.toml has no [ai] binding and sets MOD_FAKE=1).
// It mimics the real response shapes observed from the live models. Triggers (all test-only):
//   text contains FAKE_UNSAFE -> Llama Guard says "unsafe\nS1";  FAKE_UNSAFE_S6 -> "unsafe\nS6" (a note-only category);  FAKE_INJECT -> injection model says INJECTION;
//   FAKE_AIERR -> every model call throws;  image bytes whose sha256 is listed in env MOD_FAKE_FLAG_SHA (comma separated) -> "FLAG: nsfw";  MOD_FAKE_ERR_SHA -> throws.
import { createHash } from 'node:crypto';
export function createFakeAI(env) {
  const list = (k) => new Set(String(env[k] || '').split(',').map((s) => s.trim()).filter(Boolean));
  const chat = (content, neurons) => ({ choices: [{ message: { role: 'assistant', content } }], usage: { prompt_tokens: 100, completion_tokens: 3, neurons } });
  return {
    fake: true, calls: 0,
    async run(model, input) {
      const msgs = input.messages || [], last = msgs[msgs.length - 1] || {}, c = last.content;
      this.calls++;
      if (Array.isArray(c)) { // vision
        const url = c.find((x) => x.type === 'image_url')?.image_url?.url || '';
        const sha = createHash('sha256').update(Buffer.from(url.split(',')[1] || '', 'base64')).digest('hex');
        if (list('MOD_FAKE_ERR_SHA').has(sha)) throw new Error('fake vision outage');
        return chat(list('MOD_FAKE_FLAG_SHA').has(sha) ? 'FLAG: nsfw' : 'OK', 10);
      }
      const text = String(c || '');
      if (text.includes('FAKE_AIERR')) throw new Error('fake AI outage');
      if (model.includes('llama-guard')) return { response: text.includes('FAKE_UNSAFE_S6') ? '\n\nunsafe\nS6' : text.includes('FAKE_UNSAFE') ? '\n\nunsafe\nS1' : '\n\nsafe', usage: { prompt_tokens: 212, completion_tokens: 3, neurons: 9.4 } };
      return chat(text.includes('FAKE_INJECT') ? 'INJECTION' : 'CLEAN', 1.5);
    },
  };
}
