import {useEffect, useState} from "react";
import {IdentityForm,type Editor} from "./IdentityForm";
import {IdentityDetails} from "./IdentityDetails";
import {type Directory,type Tab, type Kind,count,noun,tabs,request,unitPath} from "./directory";
import {PermissionCheck} from "./PermissionCheck";
import "./identity.css";

const columns:Record<Tab,string[]>={
  users:["کاربر و شناسه","واحد سازمانی","عضویت مستقیم","وضعیت"],
  groups:["نام گروه","گروه بالادستی","اعضای مؤثر","وضعیت"],
  roles:["نقش","تعداد مجوز","گروه‌های مرتبط"],
  units:["سازمان و واحدها","بالادست","کاربران"],
  events:["زمان محلی","رکورد","اقدام","دلیل تغییر"]
};
function status(active:boolean){
  return <span className={"badge "+(active?"good":"muted")}>{active?"فعال":"غیرفعال"}</span>;
}
function rows(d:Directory,tab:Tab) {
  function names(ids:number[]) {return ids.map(id=>d.groups.find(g=>g.id===id)?.name).join("، ")||"بدون گروه"}
  switch(tab){
    case "users": return d.users.map(u=>{
      const unit=d.units.find(n=>n.id===u.unit)?.name;
      return {id:u.id,name:u.name,sub:u.username,cells:[unit,names(u.groups),status(u.active)],search:[unit,names(u.groups),u.active?"فعال":"غیرفعال"]};
    });
    case "groups":return d.groups.map(g=>({
      id:g.id,name:g.name,sub:"",cells:[g.parents.length?names(g.parents):"—",count(d.users.filter(u=>u.effective.groups.includes(g.id)).length),status(g.active)],search:[names(g.parents)]
    }));
    case "roles":return d.roles.map(r=>({
      id:r.id,name:r.name,sub:"",cells:[count(r.permissions.length),count(d.groups.filter(g=>g.roles.includes(r.id)).length)],search:[r.code,...r.permissions]
    }));
    case "units":return d.units.map(n=>{
      const path=unitPath(d.units,n.id);
      return {id:n.id,name:n.name,sub:n.parent?"واحد":"سازمان",cells:[path.at(-2)?.name??"—",count(d.users.filter(u=>u.unit===n.id).length)],search:path.map(u=>u.name),order:path.map(u=>String(u.id).padStart(10,"0")).join("/"),level:path.length-1};
    }).sort((a,b)=>a.order.localeCompare(b.order));
    case "events":return d.events.map(e=>({
      id:e.id,name:new Date(e.at).toLocaleTimeString("fa-IR"),sub:new Date(e.at).toLocaleDateString("fa-IR"),
      cells:[e.current_value.name,(e.previous?"ویرایش ":"ثبت ")+noun[e.kind],e.reason],search:[e.reason,e.current_value.name,noun[e.kind]]
    }));
  }
}
function DirectoryView({data,update,accessKey,lock}:{data:Directory;update:(d:Directory)=>void;accessKey:string;lock:()=>void}){
  const [tab,setTab]=useState<Tab>("users"),[selected,select]=useState<number|undefined>(data.users.find(u=>u.active)?.id);
  const [text,setText]=useState(""),[filter,setFilter]=useState("all");
  const [editor,setEditor]=useState<Editor|null>(null),[message,notify]=useState("");
  const entries=rows(data,tab).filter(r=>{
    const found=[r.name,r.sub,...r.search].join(" ").toLowerCase().includes(text.trim().toLowerCase());
    const base=tab==="users"?data.users:tab==="groups"?data.groups:null;
    return found&&(!base||filter==="all"||base.find(i=>i.id===r.id)?.active===(filter==="yes"));
  });
  const active=entries.find(x=>x.id===selected)??entries[0];
  const empty=!data.units.length;
  const editable=tab!=="roles"&&tab!=="events";
  function go(next:Tab,id?:number){
    setTab(next);select(id);setText("");setFilter("all");notify("");
  }
  async function save(change:Record<string,unknown>){
    if(!editor)return;
    const {id,kind}=editor;
    const next=await request(accessKey,"/"+kind+(id?"/"+id:""),change,!!id);
    update(next);setEditor(null);
    go(kind==="sample"?"users":kind,next.saved_id);
    notify(kind==="sample"?"نمونه ثبت شد. در شناسنامه کاربر اول، مسیر ارث‌بری نقش را ببینید.":"تغییرات ذخیره شد و مجوزها دوباره محاسبه شدند.");
  }
  return <>
    <div className="id-strip id-org"><div className="id-line"><strong>{data.units.find(u=>!u.parent)?.name??"سازمان ثبت نشده"}</strong>
      <span className="fine">مدیریت محلی · {count(data.users.filter(u=>u.active).length)} کاربر فعال · {count(data.groups.length)} گروه</span></div>
      <button onClick={lock} className="textbtn">قفل پنل هویت</button></div>
    <div className="id-tabs" role="navigation" aria-label="بخش‌های مدیریت هویت">
      {(Object.keys(tabs) as Tab[]).map(t=><button key={t} aria-pressed={tab===t} onClick={()=>go(t)}>
        {tabs[t]} <span>{count(data[t].length)}</span>
      </button>)}
    </div>
    {message&&<div className="id-success" role="status">{message}</div>}
    {empty&&editable?<div className="id-empty">
      <h2>ساختار دسترسی را از سازمان شروع کنید</h2>
      <p>سازمان و واحدهایش را تعریف کنید. سپس گروه‌ها را به نقش‌ها پیوند دهید و کاربران را عضو کنید.</p>
      <p className="fine">برای دیدن مسیر دسترسی از «شیفت صبح» تا «تحلیلگر امنیت»، داده نمونه بسازید.</p>
      <div className="id-line"><button className="id-primary" onClick={()=>setEditor({kind:"sample"})}>ساخت نمونه آزمایشی</button>
        <button onClick={()=>setEditor({kind:"units"})}>ثبت سازمان</button></div>
    </div>:<>
      <div className="id-toolbar">
        <input type="search" aria-label="جست‌وجو" placeholder={tab==="users"?"جست‌وجوی نام، شناسه، گروه یا واحد":"جست‌وجو در "+tabs[tab]} value={text} onChange={e=>setText(e.target.value)}/>
        {(tab==="users"||tab==="groups")&&<select aria-label="فیلتر وضعیت" value={filter} onChange={e=>setFilter(e.target.value)}>
          <option value="all">همه وضعیت‌ها</option><option value="yes">فعال</option><option value="no">غیرفعال</option>
        </select>}
        <small>{tab==="events"?"حداکثر ۱۰۰ تغییر اخیر":count(entries.length)+" مورد"}</small>
        {editable&&<button className="id-primary" onClick={()=>setEditor({kind:tab})}>+ ثبت {noun[tab]}</button>}
      </div>
      <div className={"id-grid"+(active?"":" id-single")}>
        <div className="id-column"><div className="id-list">
          {active?<div className="table-scroll"><table aria-label={tabs[tab]}><thead><tr>{columns[tab].map(t=><th key={t}>{t}</th>)}</tr></thead>
          <tbody>{entries.map(row=><tr key={row.id} className={row.id===active.id?"id-chosen":""} onClick={()=>{select(row.id);notify("")}}>
            <td><button className="id-name" aria-pressed={row.id===active.id} style={{paddingInlineStart:"level" in row?Math.min(Number(row.level),6)*14:0}}>
              {"level" in row&&Number(row.level)>0&&<span aria-hidden>↳ </span>}
              <bdi>{row.name}</bdi>{row.sub&&<small><bdi>{row.sub}</bdi></small>}
            </button></td>{row.cells.map((c,i)=><td key={i}>{c}</td>)}
          </tr>)}</tbody></table></div>:<div className="id-empty">
            <h2>{data[tab].length?"نتیجه‌ای با این فیلترها پیدا نشد":"هنوز موردی ثبت نشده است"}</h2>
            {(text||filter!=="all")&&<button onClick={()=>go(tab)}>پاک کردن فیلترها</button>}
          </div>}
        </div>
        {tab==="users"&&active&&<PermissionCheck key={active.id+"-"+data.revision} data={data} user={data.users.find(u=>u.id===active.id)!} accessKey={accessKey} go={go}/>}
        </div>
        {active&&<IdentityDetails data={data} tab={tab} id={active.id} go={go} edit={()=>setEditor({kind:tab as Kind,id:active.id})}/>}
      </div>
    </>}
    {editor&&<IdentityForm editor={editor} data={data} close={()=>setEditor(null)} save={save}/>}
  </>
}

export function IdentityPanel({enabled,database,refresh}:{enabled:boolean;database:string;refresh:string}){
  const [key,setKey]=useState(""),[draft,setDraft]=useState("");
  const [error,setError]=useState(""),[data,setData]=useState<Directory|null>(null),[busy,setBusy]=useState(false);
  function lock(){setBusy(false);setData(null);setDraft("");setKey("");setError("")}
  useEffect(()=>{
    if(!key)return;
    let live=true;
    setBusy(true);
    request(key).then(d=>{if(live){setError("");setData(prev=>prev&&prev.revision>d.revision?prev:d)}}).catch(e=>{
      if(live){lock();setError(e instanceof Error?e.message:"ارتباط با مدیریت هویت برقرار نشد.")}
    }).finally(()=>{if(live)setBusy(false)});
    return ()=>{live=false};
  },[key,refresh]);
  const needsSetup=!enabled||database!=="ready";
  return <div className="identity">
    {needsSetup||!data?<div className="id-gate">
      <div className="id-strip"><h2>مدیریت هویت محلی</h2><span className="badge muted">محیط توسعه</span></div>
      <div className="id-pad">
        {needsSetup?<>
          <h3>{database==="unavailable"?"اتصال به پایگاه داده برقرار نشد":database==="schema_mismatch"?"ساختار پایگاه داده ناسازگار است":database==="migration_required"?"به‌روزرسانی ساختار پایگاه داده لازم است":"مدیریت هویت فعال نشده است"}</h3>
          {["unavailable","schema_mismatch"].includes(database)?<p>وضعیت اتصال و نسخه ساختار را در «سلامت و عملیات» بررسی کنید. پایگاه داده را پاک نکنید.</p>:<>
            <p>اجرای فعلی را در ترمینال متوقف کنید و از پوشه پروژه دستور زیر را اجرا کنید.</p>
            <code dir="ltr">.\.venv\Scripts\python.exe -m src.nexora.cli --database --migrate --identity-admin</code>
            <small>برای آزمایش هر چهار ماژول، در نسخه کامل مخزن گزینه <bdi dir="ltr">--profile integrated</bdi> را اضافه کنید.</small>
          </>}
        </>:<form onSubmit={e=>{e.preventDefault();if(!busy){setKey(draft.trim());setDraft("")}}}>
          <label htmlFor="access">کلید موقت مدیریت</label>
          <p>کلید چاپ‌شده در ترمینال همین اجرا را وارد کنید. رمز پایگاه داده را اینجا ننویسید.</p>
          <div className="id-key"><input id="access" autoComplete="off" type="password" dir="ltr" value={draft} required
            maxLength={128} pattern="[a-zA-Z0-9_\-]+" onChange={e=>setDraft(e.target.value)}/>
            <button type="submit" className="id-primary" disabled={busy}>{busy?"در حال بررسی…":"باز کردن پنل"}</button></div>
          {error&&<p role="alert" className="error">{error}</p>}
          <small>کلید فقط در حافظه این صفحه می‌ماند و پس از راه‌اندازی مجدد سرور تغییر می‌کند.</small>
        </form>}
      </div>
    </div>:<DirectoryView data={data} update={setData} accessKey={key} lock={lock}/>}
    <p className="id-disclaimer">این بخش برای داده‌های ساختگی است. نقش‌ها و مجوزهای محاسبه‌شده پیش‌نمایش هستند. ورود کاربران و اعمال سیاست روی ماژول‌ها در مراحل بعدی انجام می‌شود.</p>
  </div>;
}
