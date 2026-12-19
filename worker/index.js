const COOKIE = "deutschlernen_session";
const SESSION_SECONDS = 7 * 24 * 60 * 60;
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
});
const fail = (message, status = 400) => Object.assign(new Error(message), { status });
const now = () => new Date().toISOString();
const validName = v => typeof v === "string" && v.trim().length > 0 && v.trim().length <= 80;
const validSerial = v => /^\d{4}$/.test(String(v || ""));
const userDto = u => ({ id: u.id, serial: String(u.serial), firstName: u.first_name, lastName: u.last_name, role: "user" });
function constantTimeTextEquals(a, b) {
  const left = new TextEncoder().encode(String(a ?? ""));
  const right = new TextEncoder().encode(String(b ?? ""));
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0 && left.length > 0;
}

async function hmac(secret, value) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)));
}
const b64 = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const unb64 = value => Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0));
async function signSession(claims, secret) {
  const body = b64(new TextEncoder().encode(JSON.stringify({ ...claims, exp: Math.floor(Date.now()/1000) + SESSION_SECONDS })));
  return body + "." + b64(await hmac(secret, body));
}
async function readSession(request, secret) {
  try {
    if (!secret) return null;
    const cookie = request.headers.get("cookie") || "";
    const token = cookie.split(";").map(x => x.trim()).find(x => x.startsWith(COOKIE + "="))?.slice(COOKIE.length + 1);
    if (!token) return null;
    const parts = token.split(".");
    if (parts.length !== 2) return null;
    const [body, signature] = parts;
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    if (!await crypto.subtle.verify("HMAC", key, unb64(signature), new TextEncoder().encode(body))) return null;
    const claims = JSON.parse(new TextDecoder().decode(unb64(body)));
    return Number.isFinite(claims.exp) && claims.exp > Math.floor(Date.now() / 1000) ? claims : null;
  } catch { return null; }
}
const cookieHeader = token => `${COOKIE}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_SECONDS}`;
const clearCookie = `${COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
async function sessionResponse(data, claims, env, status=200) {
  if (!env.AUTH_SECRET || new TextEncoder().encode(env.AUTH_SECRET).length < 32) throw fail("AUTH_SECRET باید حداقل ۳۲ بایت تصادفی باشد.", 500);
  return json(data, status, { "set-cookie": await signSession(claims, env.AUTH_SECRET).then(cookieHeader) });
}
async function getSetting(db, key) {
  const row = await db.prepare("SELECT value FROM app_settings WHERE key=?").bind(key).first();
  return row?.value ?? null;
}
async function putSetting(db, key, value) {
  await db.prepare("INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    .bind(key, String(value)).run();
}
async function requireSession(request, env, admin=false) {
  if (!env.AUTH_SECRET) throw fail("تنظیم AUTH_SECRET در Worker انجام نشده است.", 500);
  const claims = await readSession(request, env.AUTH_SECRET);
  if (!claims) throw fail("ابتدا وارد حساب شوید.", 401);
  if (admin && claims.role !== "admin") throw fail("دسترسی مدیر لازم است.", 403);
  if (claims.role !== "admin") {
    const u = await env.DB.prepare("SELECT id,locked FROM app_users WHERE id=?").bind(Number(claims.uid)).first();
    if (!u || u.locked) throw fail("این حساب فعال نیست. دوباره وارد شوید.", 401);
  }
  return claims;
}
async function passwordHash(password, pepper) {
  if (!pepper) throw fail("تنظیم PASSWORD_PEPPER در Worker انجام نشده است.", 500);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(String(password) + pepper), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" }, material, 256);
  return "pbkdf2$310000$" + b64(salt) + "$" + b64(new Uint8Array(bits));
}
async function passwordMatches(password, stored, pepper) {
  try {
    if (!stored || !pepper) return false;
    const [scheme, roundsText, saltText, hashText] = String(stored).split("$");
    const rounds = Number(roundsText);
    if (scheme !== "pbkdf2" || !Number.isInteger(rounds) || rounds < 100000 || rounds > 1000000 || !saltText || !hashText) return false;
    const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(String(password) + pepper), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unb64(saltText), iterations: rounds, hash: "SHA-256" }, material, 256);
    const actual = b64(new Uint8Array(bits));
    return constantTimeTextEquals(actual, hashText);
  } catch { return false; }
}
function safeDemoConfig(value) {
  const src = value && typeof value === "object" ? value : {};
  const raw = src.demoOverrides && typeof src.demoOverrides === "object" && !Array.isArray(src.demoOverrides) ? src.demoOverrides : {};
  const demoOverrides = {};
  for (const [k,v] of Object.entries(raw)) if (/^[a-z0-9-]{1,60}$/i.test(k) && typeof v === "boolean") demoOverrides[k]=v;
  return { demoMode:!!src.demoMode, demoOverrides };
}
async function demoConfig(db) {
  try { return safeDemoConfig(JSON.parse(await getSetting(db,"global_demo_config") || "{}")); }
  catch { return safeDemoConfig(null); }
}
async function bodyJson(request) {
  const text = await request.text();
  if (text.length > 1_000_000) throw fail("حجم اطلاعات ارسالی بیش از حد مجاز است.",413);
  if (!text) return {};
  try { return JSON.parse(text); } catch { throw fail("بدنه درخواست JSON معتبر نیست."); }
}
function checkOrigin(request) {
  const origin = request.headers.get("origin");
  if (!origin) return;
  let originUrl;
  try { originUrl = new URL(origin); } catch { throw fail("مبدأ درخواست نامعتبر است.", 403); }
  const requestUrl = new URL(request.url);
  if (originUrl.origin !== requestUrl.origin) throw fail("درخواست از مبدأ نامعتبر رد شد.", 403);
}
async function route(request, env) {
  if (!env.DB) throw fail("Binding دیتابیس با نام DB متصل نیست.",500);
  const url=new URL(request.url), path=url.pathname.replace(/^\/api(?=\/|$)/,"") || "/";
  const method=request.method;
  const db=env.DB;
  const body=["POST","PUT","PATCH"].includes(method) ? await bodyJson(request) : {};
  if (!["GET","HEAD","OPTIONS"].includes(method)) checkOrigin(request);

  if (path==="/health" && method==="GET") {
    await db.prepare("SELECT 1").first();
    return json({ok:true,storage:"cloudflare-d1"});
  }
  if (path==="/auth/request-code" && method==="POST") {
    const mode=body.mode==="login"?"login":"register";
    let firstName="",lastName="",userId=null;
    if (mode==="register") {
      if(!validName(body.firstName)||!validName(body.lastName)) throw fail("نام و نام خانوادگی الزامی است.");
      firstName=body.firstName.trim(); lastName=body.lastName.trim();
      const exists=await db.prepare("SELECT id FROM app_users WHERE lower(trim(first_name))=lower(?) AND lower(trim(last_name))=lower(?)").bind(firstName,lastName).first();
      if(exists) throw fail("این نام و نام خانوادگی قبلاً ثبت شده است. برای ورود از شناسه و سریال استفاده کنید.",409);
    } else {
      if(!/^\d+$/.test(String(body.id||""))||!validSerial(body.serial)) throw fail("شناسه یا سریال نادرست است.",401);
      const u=await db.prepare("SELECT id,locked,first_name,last_name FROM app_users WHERE id=? AND serial=?").bind(Number(body.id),String(body.serial)).first();
      if(!u||u.locked) throw fail(u?.locked?"این حساب توسط مدیر مسدود شده است.":"شناسه یا سریال نادرست است.",401);
      userId=u.id; firstName=u.first_name; lastName=u.last_name;
    }
    const requestId=[...crypto.getRandomValues(new Uint8Array(18))].map(x=>x.toString(16).padStart(2,"0")).join("");
    const code=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,"0");
    await db.prepare("INSERT INTO verification_requests(id,mode,first_name,last_name,user_id,code,status,created_at) VALUES(?,?,?,?,?,?,?,?)")
      .bind(requestId,mode,firstName,lastName,userId,code,"pending",now()).run();
    return json({requestId,message:"درخواست کد تأیید برای مدیر ارسال شد."},201);
  }
  if(path==="/auth/cancel-code"&&method==="POST"){
    if (!/^[a-f0-9]{36}$/.test(String(body.requestId || ""))) throw fail("شناسه درخواست معتبر نیست.");
    await db.prepare("DELETE FROM verification_requests WHERE id=?").bind(String(body.requestId)).run();
    return json({ok:true});
  }
  if(path==="/auth/complete-verification"&&method==="POST"){
    if (!/^[a-f0-9]{36}$/.test(String(body.requestId || ""))) throw fail("درخواست تأیید معتبر نیست.");
    const rec=await db.prepare("SELECT * FROM verification_requests WHERE id=?").bind(String(body.requestId||"")).first();
    if(!rec) throw fail("درخواست پیدا نشد یا قبلاً استفاده شده است.",404);
    if(rec.status!=="approved" && (!/^\d{6}$/.test(String(body.code||""))||String(body.code)!==String(rec.code))) throw fail("کد تأیید اشتباه است یا مدیر هنوز درخواست را تأیید نکرده است.",401);
    let user;
    if(rec.mode==="register"){
      const duplicateName=await db.prepare("SELECT id FROM app_users WHERE lower(trim(first_name))=lower(?) AND lower(trim(last_name))=lower(?)").bind(rec.first_name,rec.last_name).first();
      if(duplicateName)throw fail("این نام و نام خانوادگی قبلاً ثبت شده است.",409);
      const demo=await demoConfig(db), initial={demoMode:demo.demoMode,demoOverrides:demo.demoOverrides,userCustomDemo:false};
      let inserted;
      for(let i=0;i<8;i++){
        const serial=String(crypto.getRandomValues(new Uint32Array(1))[0]%9000+1000);
        try {
          const result=await db.prepare("INSERT INTO app_users(serial,first_name,last_name,role,locked,data,created_at,updated_at) VALUES(?,?,?,'user',0,?,?,?)")
            .bind(serial,rec.first_name,rec.last_name,JSON.stringify(initial),now(),now()).run();
          inserted=await db.prepare("SELECT * FROM app_users WHERE id=?").bind(result.meta.last_row_id).first(); break;
        } catch(e) { if(!String(e.message).includes("UNIQUE")) throw e; }
      }
      if(!inserted) throw fail("ساخت حساب انجام نشد؛ دوباره تلاش کنید.",503);
      user=inserted;
    } else {
      user=await db.prepare("SELECT * FROM app_users WHERE id=?").bind(rec.user_id).first();
      if(!user||user.locked) throw fail("این حساب دیگر فعال نیست.",401);
    }
    await db.prepare("DELETE FROM verification_requests WHERE id=?").bind(rec.id).run();
    return sessionResponse({user:userDto(user),state:JSON.parse(user.data||"{}")},{role:"user",uid:user.id},env);
  }
  if((path==="/auth/admin"||path==="/auth/admin-id")&&method==="POST"){
    if(path==="/auth/admin-id" && (String(body.id)!=="1"||String(body.serial)!=="8168")) throw fail("شناسه یا سریال مدیر نادرست است.",401);
    const stored=await getSetting(db,"admin_password_hash")||env.ADMIN_PASSWORD_HASH;
    const valid=stored?await passwordMatches(body.password,stored,env.PASSWORD_PEPPER):constantTimeTextEquals(body.password||"",env.ADMIN_PASSWORD||"");
    if(!valid) throw fail("رمز مدیر اشتباه است.",401);
    if(path==="/auth/admin-id"){
      const admin=await db.prepare("SELECT id FROM app_users WHERE id=1 AND serial='8168' AND locked=0").first();
      if(!admin) throw fail("حساب مدیر با شناسه و سریال تعیین‌شده پیدا نشد یا غیرفعال است.",401);
    }
    return sessionResponse({user:{id:-1,firstName:"Administrator",lastName:"",role:"admin"},state:{}},{role:"admin",uid:0},env);
  }
  if(path==="/auth/logout"&&method==="POST") return json({ok:true},200,{"set-cookie":clearCookie});
  if(path==="/auth/me"&&method==="GET"){
    const c=await readSession(request,env.AUTH_SECRET||"");
    if(!c) return json({authenticated:false});
    if(c.role==="admin") return json({authenticated:true,user:{id:-1,firstName:"Administrator",lastName:"",role:"admin"},state:{}});
    const u=await db.prepare("SELECT * FROM app_users WHERE id=? AND locked=0").bind(Number(c.uid)).first();
    if(!u) return json({authenticated:false},200,{"set-cookie":clearCookie});
    return json({authenticated:true,user:userDto(u),state:JSON.parse(u.data||"{}")});
  }
  if(path==="/state"&&(method==="GET"||method==="PUT")){
    const c=await requireSession(request,env);
    if(method==="GET"){
      if(c.role==="admin") return json({state:{}});
      const u=await db.prepare("SELECT data FROM app_users WHERE id=?").bind(Number(c.uid)).first();
      return json({state:u?JSON.parse(u.data||"{}"):{}});
    }
    if(!body.state||typeof body.state!=="object"||Array.isArray(body.state)) throw fail("ساختار اطلاعات ارسالی معتبر نیست.");
    const id=c.role==="admin"?Number(body.state.user?.id||0):Number(c.uid);
    if(!Number.isSafeInteger(id)||id<=0) return c.role==="admin"?json({ok:true,skipped:true}):(()=>{throw fail("شناسه کاربر معتبر نیست.")})();
    const u=await db.prepare("SELECT id,serial,first_name,last_name FROM app_users WHERE id=?").bind(id).first();
    if(!u) throw fail("کاربر موردنظر پیدا نشد.",404);
    const data={...body.state,user:{...(body.state.user||{}),id:u.id,firstName:u.first_name,lastName:u.last_name,serial:String(u.serial)}};
    await db.prepare("UPDATE app_users SET data=?,updated_at=? WHERE id=?").bind(JSON.stringify(data),now(),id).run();
    return json({ok:true});
  }
  if(path==="/settings/demo"&&method==="GET"){await requireSession(request,env);return json({config:await demoConfig(db)});}
  if(path==="/admin/settings/demo"&&method==="GET"){await requireSession(request,env,true);return json({config:await demoConfig(db)});}
  if(path==="/admin/settings/demo"&&method==="PUT"){
    await requireSession(request,env,true);const config=safeDemoConfig(body.config);
    await putSetting(db,"global_demo_config",JSON.stringify(config));return json({ok:true,config});
  }
  if(path==="/admin/verification-requests"&&method==="GET"){
    await requireSession(request,env,true);
    const {results=[]}=await db.prepare("SELECT * FROM verification_requests ORDER BY created_at ASC").all();
    return json({requests:results.map(r=>({id:r.id,mode:r.mode,firstName:r.first_name,lastName:r.last_name,userId:r.user_id,code:r.code,status:r.status,createdAt:r.created_at}))});
  }
  const approve=path.match(/^\/admin\/verification-requests\/([a-f0-9]{36})\/approve$/);
  if(approve&&method==="POST"){await requireSession(request,env,true);const r=await db.prepare("UPDATE verification_requests SET status='approved',approved_at=? WHERE id=?").bind(now(),approve[1]).run();if(!r.meta.changes)throw fail("درخواست پیدا نشد.",404);return json({ok:true});}
  const verificationDelete=path.match(/^\/admin\/verification-requests\/([a-f0-9]{36})$/);
  if(verificationDelete&&method==="DELETE"){await requireSession(request,env,true);await db.prepare("DELETE FROM verification_requests WHERE id=?").bind(verificationDelete[1]).run();return json({ok:true});}
  if(path==="/admin/users"&&method==="GET"){
    await requireSession(request,env,true);
    const {results=[]}=await db.prepare("SELECT id,serial,first_name,last_name,locked,data,updated_at FROM app_users ORDER BY id ASC").all();
    return json({users:results.map(u=>{const data=JSON.parse(u.data||"{}");return {...userDto(u),locked:!!u.locked,score:data.totalDone||0,totalDone:data.totalDone||0,totalErrors:data.totalErrors||0,data,updatedAt:u.updated_at};})});
  }
  if(path==="/admin/users"&&method==="POST"){
    await requireSession(request,env,true);if(!validName(body.firstName)||!validName(body.lastName))throw fail("نام و نام خانوادگی الزامی است.");
    const d=await demoConfig(db),data={demoMode:d.demoMode,demoOverrides:d.demoOverrides,userCustomDemo:false};
    for(let i=0;i<8;i++){const serial=String(crypto.getRandomValues(new Uint32Array(1))[0]%9000+1000);try{
      const r=await db.prepare("INSERT INTO app_users(serial,first_name,last_name,role,locked,data,created_at,updated_at) VALUES(?,?,?,'user',0,?,?,?)").bind(serial,body.firstName.trim(),body.lastName.trim(),JSON.stringify(data),now(),now()).run();
      const u=await db.prepare("SELECT * FROM app_users WHERE id=?").bind(r.meta.last_row_id).first();return json({user:userDto(u)},201);
    }catch(e){if(!String(e.message).includes("UNIQUE"))throw e;if(i===7)throw fail("نام یا سریال واردشده قبلاً ثبت شده است.",409);}}
    throw fail("ساخت کاربر انجام نشد.",503);
  }
  const userRoute=path.match(/^\/admin\/users\/(\d+)$/);
  if(userRoute&&method==="PATCH"){
    await requireSession(request,env,true);
    const id=Number(userRoute[1]);
    const u=await db.prepare("SELECT * FROM app_users WHERE id=?").bind(id).first();
    if(!u)throw fail("کاربر پیدا نشد.",404);
    const sets=[],vals=[];
    if(typeof body.locked==="boolean"){sets.push("locked=?");vals.push(body.locked?1:0);}
    let nextData;
    if(body.serial!==undefined){
      if(!validSerial(body.serial))throw fail("سریال باید دقیقاً ۴ رقم باشد.");
      sets.push("serial=?");vals.push(String(body.serial));
    }
    if(body.newId!==undefined){
      if(!/^\d+$/.test(String(body.newId))||!Number.isSafeInteger(Number(body.newId))||Number(body.newId)<=0)throw fail("شناسه جدید معتبر نیست.");
      const duplicate=await db.prepare("SELECT id FROM app_users WHERE id=? AND id<>?").bind(Number(body.newId),id).first();
      if(duplicate)throw fail("این شناسه قبلاً استفاده شده است.",409);
      sets.push("id=?");vals.push(Number(body.newId));
      try{nextData=JSON.parse(u.data||"{}");}catch{nextData={};}
      if(nextData.user){nextData.user.id=Number(body.newId);if(body.serial!==undefined)nextData.user.serial=String(body.serial);}
    }else if(body.serial!==undefined){
      try{nextData=JSON.parse(u.data||"{}");}catch{nextData={};}
      if(nextData.user)nextData.user.serial=String(body.serial);
    }
    if(nextData!==undefined){sets.push("data=?");vals.push(JSON.stringify(nextData));}
    if(!sets.length)throw fail("تغییری ارسال نشده است.");
    sets.push("updated_at=?");vals.push(now());vals.push(id);
    try{await db.prepare("UPDATE app_users SET "+sets.join(",")+" WHERE id=?").bind(...vals).run();}
    catch(e){if(String(e.message).includes("UNIQUE"))throw fail("شناسه یا سریال واردشده قبلاً استفاده شده است.",409);throw e;}
    return json({ok:true});
  }
  if(userRoute&&method==="DELETE"){await requireSession(request,env,true);await db.prepare("DELETE FROM app_users WHERE id=?").bind(Number(userRoute[1])).run();return json({ok:true});}
  if(path==="/security/verify-demo"&&method==="POST"||path==="/security/verify-reset"&&method==="POST"){
    await requireSession(request,env);const key=path.includes("demo")?"demo_password_hash":"reset_password_hash";
    const stored=await getSetting(db,key)||env[key.toUpperCase()];
    if(!stored||!await passwordMatches(body.password||"",stored,env.PASSWORD_PEPPER))throw fail("رمز واردشده اشتباه است یا هنوز توسط مدیر تنظیم نشده است.",401);
    return json({ok:true});
  }
  if(path==="/admin/passwords"&&method==="POST"){
    await requireSession(request,env,true);
    for(const key of ["admin","demo","reset"]){if(body[key]===undefined||body[key]==="")continue;if(typeof body[key]!=="string"||body[key].length<8||body[key].length>256)throw fail("هر رمز جدید باید حداقل ۸ نویسه داشته باشد.");await putSetting(db,key+"_password_hash",await passwordHash(body[key],env.PASSWORD_PEPPER));}
    return json({ok:true});
  }
  return json({error:"مسیر API پیدا نشد."},404);
}
export default {
  async fetch(request, env) {
    if(request.method==="OPTIONS") return new Response(null,{status:204,headers:{ "cache-control":"no-store" }});
    try { return await route(request,env); }
    catch(error) { const status=Number(error.status)||500;if(status>=500)console.error("Deutschlernen Worker error:",error);return json({error:status>=500?"خطای داخلی سرور یا پایگاه داده رخ داد.":error.message},status); }
  }
};
