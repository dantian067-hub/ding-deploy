import json,tempfile,time,unittest
from pathlib import Path
from PIL import Image,ImageDraw,ImageFont
from image_review import inspect_image

class ImageTest(unittest.TestCase):
    def test_real_english_ocr(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp);path=p/"image.png";feed=p/"intel.json"
            image=Image.new("RGB",(1400,160),"white")
            font=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",48)
            ImageDraw.Draw(image).text((25,35),"https://known-risk.invalid/",font=font,fill="black")
            image.save(path)
            feed.write_text(json.dumps({"as_of":time.time(),"domains":["known-risk.invalid"]}))
            r=inspect_image(path,feed,"eng")
            self.assertEqual(r["engines"]["ocr"],"ok")
            self.assertTrue(any(x["risk"]=="high" for x in r["link_reviews"]))
            self.assertNotIn("known-risk",json.dumps(r))
