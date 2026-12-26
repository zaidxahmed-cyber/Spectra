import { describe, expect, it } from 'vitest';
import { assessmentStyles, labelStyles, readEvents, sourceLabel } from './pipeline';

const stream = (parts: string[]) => new Response(new ReadableStream({
  start(controller) {
    parts.forEach((part) => controller.enqueue(new TextEncoder().encode(part)));
    controller.close();
  },
}));

describe('readEvents', () => {
  it('joins events that arrive in pieces and ignores heartbeats', async () => {
    const seen: any[] = [];
    await readEvents(stream([': heartbeat\n\n', 'data: {"con', 'tent":"a"}\n\ndata: [DONE]\n\n']), (e) => seen.push(e));
    expect(seen).toEqual([{ content: 'a' }]);
  });
  it('throws on an error event', async () => {
    await expect(readEvents(stream(['data: {"type":"error","error":"no key"}\n\n']), () => {})).rejects.toThrow('no key');
  });
  it('throws the server message on a failed request', async () => {
    await expect(readEvents(new Response('{"error":"Unknown case"}', { status: 404 }), () => {})).rejects.toThrow('Unknown case');
  });
});

describe('labels', () => {
  it('never shows an uncertain or missing verdict as malicious or benign', () => {
    expect(labelStyles('INCONCLUSIVE').label).toContain('INCONCLUSIVE');
    expect(labelStyles('NOT MALICIOUS').label).toBe('NO VERDICT');
    expect(labelStyles(undefined).label).toBe('NO VERDICT');
  });
  it('reads the assessment by its start', () => {
    expect(assessmentStyles('LIKELY BENIGN, not malicious').label).toContain('BENIGN');
  });
  it('marks live proxies', () => {
    expect(sourceLabel({ source: 'live_host', proxy: true })).toBe('LIVE PROXY');
    expect(sourceLabel({ source: null })).toBe('NO RESULT');
  });
});
