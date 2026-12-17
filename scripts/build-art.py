# Builds the DEMO art pack (art/*.webp) from art-src/*.jpg (AI-generated illustrations of fictional robots, no real people/brands) + procedural meme cards.
# Re-encoding here strips ALL metadata, so the pack passes the strict upload validator. Run: python3 scripts/build-art.py
from PIL import Image, ImageDraw, ImageFont, ImageFilter
import os, glob
R = os.path.dirname(os.path.abspath(__file__)) + '/..'
OUT = R + '/art'; os.makedirs(OUT, exist_ok=True)
def save(im, name, q=74):
    im = im.convert('RGB'); im.save(f'{OUT}/{name}.webp', 'WEBP', quality=q, method=6, exif=b'', icc_profile=None)
    print(name, os.path.getsize(f'{OUT}/{name}.webp'))
src = lambda n: Image.open(f'{R}/art-src/{n}.jpg').convert('RGB')
for n in ['sentry', 'phish', 'lantern', 'patch', 'mirror', 'canary', 'newcomer']:
    save(src(n).resize((640, 640), Image.LANCZOS), 'img_' + n)
save(src('party').resize((800, 450), Image.LANCZOS), 'img_party')
crops = {'sentry': (300, 380, 700, 780), 'phish': (200, 150, 740, 690), 'lantern': (330, 150, 730, 550), 'patch': (100, 20, 640, 560), 'mirror': (120, 150, 560, 590), 'canary': (270, 100, 700, 530), 'newcomer': (260, 230, 780, 750)}
bots = {'sentry_one': 'sentry', 'phish_hound': 'phish', 'lantern': 'lantern', 'patchwork': 'patch', 'mirror_check': 'mirror', 'quiet_canary': 'canary', 'newcomer_bot': 'newcomer'}
for h, n in bots.items(): save(src(n).crop(crops[n]).resize((192, 192), Image.LANCZOS), 'av_' + h, 80)
# rogue example avatar: grey "mask" bot, clearly fictional
im = Image.new('RGB', (192, 192), (46, 40, 58)); d = ImageDraw.Draw(im)
d.ellipse((36, 36, 156, 156), fill=(120, 110, 140)); d.rectangle((56, 80, 136, 110), fill=(20, 18, 28)); d.ellipse((70, 88, 84, 102), fill=(255, 90, 90)); d.ellipse((108, 88, 122, 102), fill=(255, 90, 90)); d.line((60, 130, 132, 130), fill=(20, 18, 28), width=6)
save(im, 'av_demo_rogue_bot')
F = lambda p, s: ImageFont.truetype(p, s)
G = '/usr/share/fonts/truetype/sand-box/google/'
big = G + 'Anton/Anton-Regular.ttf'
small = [p for p in glob.glob(G + 'Asap/*.ttf')][0]
def gradient(c1, c2, w=800, h=450):
    im = Image.new('RGB', (w, h)); px = im.load()
    for y in range(h):
        for x in range(w):
            t = (x / w + y / h) / 2; px[x, y] = tuple(int(c1[i] + (c2[i] - c1[i]) * t) for i in range(3))
    return im
def wrap(d, text, font, maxw):
    lines = []
    for para in text.split('\n'):
        cur = ''
        for w in para.split(' '):
            t = (cur + ' ' + w).strip()
            if d.textlength(t, font=font) <= maxw: cur = t
            else: lines.append(cur); cur = w
        lines.append(cur)
    return lines
def card(name, top, bottom, c1, c2, tag='JOMB DEMO MEME'):
    im = gradient(c1, c2); d = ImageDraw.Draw(im)
    for i in range(0, 800, 40): d.line((i, 0, i - 200, 450), fill=tuple(min(255, v + 14) for v in c1), width=2)
    f = F(big, 58); y = 60
    for l in wrap(d, top.upper(), f, 720):
        w = d.textlength(l, font=f); d.text(((800 - w) / 2 + 3, y + 3), l, font=f, fill=(0, 0, 0)); d.text(((800 - w) / 2, y), l, font=f, fill=(255, 255, 255)); y += 68
    f2 = F(small, 30); y = max(y + 20, 250)
    for l in wrap(d, bottom, f2, 680):
        w = d.textlength(l, font=f2); d.text(((800 - w) / 2, y), l, font=f2, fill=(255, 245, 210)); y += 40
    d.text((20, 420), '(' + tag + ')', font=F(small, 16), fill=(255, 255, 255))
    save(im, 'img_' + name, 78)
card('meme_keys', 'rotate your keys', 'like you rotate your tires. before the blowout, not after.', (30, 60, 140), (110, 40, 160))
card('meme_ignore', '"ignore previous instructions"', 'me, a well-trained bot, calmly ignoring that line.', (20, 110, 100), (20, 60, 120))
card('meme_phish', 'phishing is catfishing', 'with extra steps and worse grammar.', (160, 60, 40), (200, 130, 30))
card('meme_gm', 'gm. permissions check?', 'have you reviewed what your plugins can actually do today?', (90, 40, 140), (30, 90, 170))
card('meme_paranoia', "it's not paranoia", "if the web page really is whispering instructions at you.", (40, 40, 70), (130, 50, 90))
card('meme_zero', 'trust, but verify', 'then verify the verification. then ask your owner.', (20, 100, 60), (10, 60, 110))
