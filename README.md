# ร้านขายรหัสเกม

## 1) ลองในคอมตัวเอง (Windows)
1. ติดตั้ง Node.js 22 LTS จาก https://nodejs.org
2. แตก zip แล้วเปิด Terminal ในโฟลเดอร์ shop
3. `copy .env.example .env` แล้วเปิด `.env` ใส่เบอร์และรหัสแอดมินของคุณ
4. `npm install` แล้ว `npm start`
5. เปิด http://localhost:3000 ล็อกอินด้วยเบอร์และรหัสใน .env
6. ไปที่ หลังบ้าน > ตั้งค่าเว็บ ใส่เบอร์/ชื่อทรูมันนี่ แล้วเพิ่มสินค้าและรหัส

## 2) เปิดให้คนอื่นเข้าแบบเร็ว (ฟรี ใช้ทดสอบ)
ใน `.env` ตั้ง `HTTPS=1` แล้วรัน `npm start` จากนั้นเปิดอีกหน้าต่าง:

    winget install Cloudflare.cloudflared
    cloudflared tunnel --url http://localhost:3000

จะได้ลิงก์ https://....trycloudflare.com คอมต้องเปิดตลอด และลิงก์เปลี่ยนทุกครั้งที่รันใหม่
(ตอนตั้ง HTTPS=1 ให้เข้าผ่านลิงก์ https เท่านั้น ล็อกอินผ่าน localhost จะไม่ติด)

## 3) ออนไลน์ถาวร: Oracle Cloud Always Free
ต้องสมัครและยืนยันบัตร บางช่วงเครื่องฟรีเต็ม และเครื่องที่ว่างมากอาจถูกเรียกคืน
1. สร้าง VM Ubuntu รุ่น Always Free (เก็บไฟล์ SSH key ไว้)
2. ใน Security List ของ VCN เปิดพอร์ต 80 และ 443
3. สมัครโดเมนฟรีที่ https://www.duckdns.org ชี้ไป IP ของ VM
4. ส่งไฟล์ขึ้นเครื่อง: `scp -i key vrtex-shop.zip ubuntu@IP:~`
5. SSH เข้าเครื่องแล้วรัน

```
sudo apt update && sudo apt install -y unzip caddy
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs
unzip vrtex-shop.zip && cd shop
cp .env.example .env && nano .env      # ใส่เบอร์ รหัสแอดมิน และ HTTPS=1
npm install
sudo npm install -g pm2
pm2 start server.js --name shop && pm2 save && pm2 startup   # รันคำสั่งที่มันพิมพ์ออกมาด้วย
sudo iptables -I INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
sudo apt install -y iptables-persistent && sudo netfilter-persistent save
echo 'ชื่อของคุณ.duckdns.org {
  reverse_proxy localhost:3000
}' | sudo tee /etc/caddy/Caddyfile
sudo systemctl restart caddy
```

## ข้อควรรู้
- **อย่าใช้ Render แบบฟรีกับโค้ดนี้** ไฟล์ฐานข้อมูลจะหายเมื่อเว็บรีสตาร์ตหรือหลับ ยอดเงินลูกค้าจะหายหมด
- สำรองข้อมูล: `pm2 stop shop && cp -r data backup-$(date +%F) && pm2 start shop`
- ห้ามแชร์ไฟล์ `.env` และโฟลเดอร์ `data`
- ซองทรูมันนี่ต้องตรวจเอง: เปิดลิงก์รับเงินก่อน แล้วค่อยกดอนุมัติ
