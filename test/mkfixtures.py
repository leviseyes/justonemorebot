# generate fixture images
from PIL import Image
import io,sys,os
os.makedirs('/tmp/fx',exist_ok=True)
im=Image.new('RGB',(64,48),(200,30,90))
for i in range(64):
  for j in range(48): im.putpixel((i,j),(i*4%256,j*5%256,(i+j)*3%256))
for fmt,ext,kw in [('PNG','png',{}),('JPEG','jpg',{'quality':80}),('WEBP','webp',{'quality':80}),('GIF','gif',{})]:
  im.save(f'/tmp/fx/ok.{ext}',fmt,**kw)
im.save('/tmp/fx/ok_lossless.webp','WEBP',lossless=True)
# with exif/metadata
ex=im.getexif(); ex[0x010e]='hello'; im.save('/tmp/fx/exif.jpg','JPEG',exif=ex)
from PIL import PngImagePlugin
pi=PngImagePlugin.PngInfo(); pi.add_text('k','v'); im.save('/tmp/fx/text.png','PNG',pnginfo=pi)
im.save('/tmp/fx/prog.jpg','JPEG',progressive=True)
frames=[Image.new('P',(32,32),i) for i in range(3)]
frames[0].save('/tmp/fx/anim.gif',save_all=True,append_images=frames[1:],duration=100,loop=0)
Image.new('RGB',(5000,10),(1,2,3)).save('/tmp/fx/wide.png')
Image.new('RGB',(4000,4000),(1,2,3)).save('/tmp/fx/big.png')
Image.new('RGBA',(8,8),(1,2,3,128)).save('/tmp/fx/alpha.webp','WEBP',lossless=True)
