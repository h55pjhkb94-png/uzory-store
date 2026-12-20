require("dotenv").config();
const express=require("express"), session=require("express-session"), SQLiteStore=require("connect-sqlite3")(session);
const Database=require("better-sqlite3"), bcrypt=require("bcryptjs"), helmet=require("helmet");
const multer=require("multer"), path=require("path"), fs=require("fs"), crypto=require("crypto");
const app=express(), PORT=Number(process.env.PORT||3000), ROOT=__dirname, uploadDir=path.join(ROOT,"uploads");
fs.mkdirSync(uploadDir,{recursive:true});
if(!process.env.SESSION_SECRET||process.env.SESSION_SECRET.length<32) throw new Error("Set SESSION_SECRET (32+ characters) in .env");
if(!process.env.OWNER_EMAIL||!process.env.OWNER_PASSWORD||process.env.OWNER_PASSWORD.length<12) throw new Error("Set OWNER_EMAIL and OWNER_PASSWORD (12+ characters) in .env");
const db=new Database(path.join(ROOT,"uzory.sqlite")); db.pragma("journal_mode=WAL"); db.pragma("foreign_keys=ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT NOT NULL,email TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN('owner','staff')),active INTEGER NOT NULL DEFAULT 1,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,name TEXT NOT NULL,description TEXT DEFAULT '',price INTEGER NOT NULL CHECK(price>=0),category TEXT DEFAULT 'decor',image TEXT DEFAULT '',stock INTEGER DEFAULT 0,active INTEGER DEFAULT 1,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,customer_name TEXT NOT NULL,phone TEXT NOT NULL,email TEXT DEFAULT '',address TEXT DEFAULT '',comment TEXT DEFAULT '',items_json TEXT NOT NULL,total INTEGER NOT NULL,status TEXT DEFAULT 'new',created_at TEXT DEFAULT CURRENT_TIMESTAMP);
`);
if(!db.prepare("SELECT id FROM users WHERE role='owner'").get()) db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'owner')").run(process.env.OWNER_NAME||"Владелец",process.env.OWNER_EMAIL.toLowerCase(),bcrypt.hashSync(process.env.OWNER_PASSWORD,12));
if(!db.prepare("SELECT COUNT(*) n FROM products").get().n){
 const ins=db.prepare("INSERT INTO products(name,description,price,category,stock) VALUES(?,?,?,?,?)");
 [["Шкатулка «Мандарин»","Гипсовая заготовка для росписи · 7 × 8 см",390,"boxes",10],["Подсвечник «Домик»","Гипсовая заготовка для творчества",450,"candles",8],["Шкатулка «Ёлочная шишка»","Декоративная шкатулка из гипса",520,"boxes",6],["Подсвечник «Игрушка»","Заготовка для росписи и декора",490,"candles",7],["Фигурка «Ангел»","Гипсовая фигурка для декорирования",350,"decor",12],["Шкатулка «Конфета»","Шкатулка из гипса для росписи",420,"boxes",9]].forEach(x=>ins.run(...x));
}
app.use(helmet({contentSecurityPolicy:false})); app.use(express.json({limit:"1mb"})); app.use(express.urlencoded({extended:false}));
app.use(session({store:new SQLiteStore({db:"sessions.sqlite",dir:ROOT}),secret:process.env.SESSION_SECRET,resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:8*60*60*1000}}));
app.use("/uploads",express.static(uploadDir)); app.use(express.static(path.join(ROOT,"public")));
const upload=multer({storage:multer.diskStorage({destination:(q,f,cb)=>cb(null,uploadDir),filename:(q,f,cb)=>cb(null,crypto.randomUUID()+path.extname(f.originalname).toLowerCase())}),limits:{fileSize:5*1024*1024},fileFilter:(q,f,cb)=>cb(null,["image/jpeg","image/png","image/webp"].includes(f.mimetype))});
const auth=(q,s,n)=>q.session.user?n():s.status(401).json({error:"Войдите в систему"});
const owner=(q,s,n)=>q.session.user?.role==="owner"?n():s.status(403).json({error:"Доступ только владельцу"});
const publicProduct=p=>({id:p.id,name:p.name,description:p.description,price:p.price,category:p.category,image:p.image,stock:p.stock});
app.get("/api/products",(q,s)=>s.json(db.prepare("SELECT * FROM products WHERE active=1 ORDER BY id DESC").all().map(publicProduct)));
app.get("/api/auth/me",(q,s)=>s.json({user:q.session.user||null}));
app.post("/api/auth/login",(q,s)=>{const u=db.prepare("SELECT * FROM users WHERE email=? AND active=1").get(String(q.body.email||"").trim().toLowerCase());if(!u||!bcrypt.compareSync(String(q.body.password||""),u.password_hash))return s.status(401).json({error:"Неверный логин или пароль"});q.session.regenerate(e=>{if(e)return s.status(500).json({error:"Ошибка сессии"});q.session.user={id:u.id,name:u.name,email:u.email,role:u.role};s.json({user:q.session.user});});});
app.post("/api/auth/logout",auth,(q,s)=>q.session.destroy(()=>s.json({ok:true})));
async function maxNotify(orderId,o){
 if(!process.env.MAX_BOT_TOKEN||!process.env.MAX_CHAT_ID)return;
 const lines=o.items.map(i=>`• ${i.name} × ${i.qty} — ${i.price*i.qty} ₽`).join("\n");
 const message=`🛍 Новый заказ «Узоры» №${orderId}\n\n${lines}\n\nИтого: ${o.total} ₽\nИмя: ${o.name}\nТелефон: ${o.phone}\nEmail: ${o.email||"—"}\nАдрес: ${o.address||"—"}\nКомментарий: ${o.comment||"—"}`;
 const r=await fetch("https://platform-api2.max.ru/messages?chat_id="+encodeURIComponent(process.env.MAX_CHAT_ID),{method:"POST",headers:{"Authorization":process.env.MAX_BOT_TOKEN,"Content-Type":"application/json"},body:JSON.stringify({text:message})});
 if(!r.ok)throw new Error("MAX API HTTP "+r.status+" "+(await r.text()).slice(0,300));
}
app.post("/api/orders",async(q,s)=>{
 const name=String(q.body.name||"").trim(),phone=String(q.body.phone||"").trim(),email=String(q.body.email||"").trim(),address=String(q.body.address||"").trim(),comment=String(q.body.comment||"").trim(),incoming=Array.isArray(q.body.items)?q.body.items:[];
 if(name.length<2||phone.length<5||!incoming.length)return s.status(400).json({error:"Укажите имя, телефон и товары"});
 if(name.length>100||phone.length>40||email.length>150||address.length>300||comment.length>1000)return s.status(400).json({error:"Слишком длинное поле"});
 const normalized=[];let total=0;
 for(const x of incoming){const id=Number(x.id),qty=Math.max(1,Math.min(50,Number(x.qty)||1)),p=db.prepare("SELECT id,name,price,stock,active FROM products WHERE id=?").get(id);if(!p||!p.active)return s.status(400).json({error:"Товар недоступен"});if(p.stock<qty)return s.status(400).json({error:"Недостаточно товара: "+p.name});normalized.push({id:p.id,name:p.name,price:p.price,qty});total+=p.price*qty;}
 const result=db.prepare("INSERT INTO orders(customer_name,phone,email,address,comment,items_json,total) VALUES(?,?,?,?,?,?,?)").run(name,phone,email,address,comment,JSON.stringify(normalized),total);
 const id=Number(result.lastInsertRowid);
 let maxSent=false;try{await maxNotify(id,{name,phone,email,address,comment,items:normalized,total});maxSent=!!process.env.MAX_BOT_TOKEN&&!!process.env.MAX_CHAT_ID;}catch(e){console.error("MAX notification failed:",e.message);}
 s.status(201).json({ok:true,orderId:id,maxSent,message:"Заказ сохранён. Мы свяжемся с вами для подтверждения."});
});
app.get("/api/admin/summary",auth,(q,s)=>s.json({products:db.prepare("SELECT COUNT(*) n FROM products WHERE active=1").get().n,orders:db.prepare("SELECT COUNT(*) n FROM orders").get().n,newOrders:db.prepare("SELECT COUNT(*) n FROM orders WHERE status='new'").get().n,revenue:db.prepare("SELECT COALESCE(SUM(total),0) n FROM orders WHERE status IN('paid','completed')").get().n}));
app.get("/api/admin/products",auth,(q,s)=>s.json(db.prepare("SELECT * FROM products ORDER BY id DESC").all()));
app.post("/api/admin/products",auth,upload.single("image"),(q,s)=>{const name=String(q.body.name||"").trim(),price=Number(q.body.price),stock=Math.max(0,Number(q.body.stock)||0);if(name.length<2||!Number.isInteger(price)||price<0)return s.status(400).json({error:"Проверьте название и цену"});const image=q.file?"/uploads/"+q.file.filename:"";const r=db.prepare("INSERT INTO products(name,description,price,category,stock,image) VALUES(?,?,?,?,?,?)").run(name,q.body.description||"",price,q.body.category||"decor",stock,image);s.status(201).json({id:r.lastInsertRowid});});
app.put("/api/admin/products/:id",auth,upload.single("image"),(q,s)=>{const id=Number(q.params.id),p=db.prepare("SELECT * FROM products WHERE id=?").get(id);if(!p)return s.status(404).json({error:"Товар не найден"});const name=String(q.body.name||p.name).trim(),price=Number(q.body.price??p.price),stock=Math.max(0,Number(q.body.stock??p.stock)||0);if(name.length<2||!Number.isInteger(price)||price<0)return s.status(400).json({error:"Проверьте название и цену"});db.prepare("UPDATE products SET name=?,description=?,price=?,category=?,stock=?,image=? WHERE id=?").run(name,q.body.description??p.description,price,q.body.category||p.category,stock,q.file?"/uploads/"+q.file.filename:p.image,id);s.json({ok:true});});
app.delete("/api/admin/products/:id",auth,(q,s)=>{db.prepare("UPDATE products SET active=0 WHERE id=?").run(Number(q.params.id));s.json({ok:true});});
app.get("/api/admin/orders",auth,(q,s)=>s.json(db.prepare("SELECT * FROM orders ORDER BY id DESC LIMIT 300").all().map(o=>({...o,items:JSON.parse(o.items_json)}))));
app.patch("/api/admin/orders/:id",auth,(q,s)=>{const allowed=["new","confirmed","paid","completed","cancelled"];if(!allowed.includes(q.body.status))return s.status(400).json({error:"Недопустимый статус"});db.prepare("UPDATE orders SET status=? WHERE id=?").run(q.body.status,Number(q.params.id));s.json({ok:true});});
app.get("/api/admin/users",owner,(q,s)=>s.json(db.prepare("SELECT id,name,email,role,active,created_at FROM users ORDER BY id").all()));
app.post("/api/admin/users",owner,(q,s)=>{const name=String(q.body.name||"").trim(),email=String(q.body.email||"").trim().toLowerCase(),password=String(q.body.password||"");if(name.length<2||!email.includes("@")||password.length<12)return s.status(400).json({error:"Имя, email и пароль от 12 символов обязательны"});try{const r=db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'staff')").run(name,email,bcrypt.hashSync(password,12));s.status(201).json({id:r.lastInsertRowid});}catch(e){s.status(409).json({error:"Этот email уже используется"});}});
app.patch("/api/admin/users/:id",owner,(q,s)=>{const id=Number(q.params.id);if(id===q.session.user.id)return s.status(400).json({error:"Нельзя отключить свою учётную запись"});db.prepare("UPDATE users SET active=? WHERE id=? AND role='staff'").run(q.body.active?1:0,id);s.json({ok:true});});
app.use((e,q,s,n)=>{console.error(e);s.status(400).json({error:e.code==="LIMIT_FILE_SIZE"?"Фото должно быть меньше 5 МБ":"Ошибка обработки запроса"});});
app.listen(PORT,()=>console.log(`Узоры: http://localhost:${PORT}`));
