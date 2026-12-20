import {type Directory,type Tab,type Kind,type Audit, count, noun,permission,unitPath} from "./directory";

type Props={data:Directory;tab:Tab;id:number;go:(tab:Tab,id:number)=>void;edit:()=>void};
const fields:Record<string,string>={name:"نام",username:"شناسه کاربری",groups:"گروه‌های مستقیم",unit:"واحد",parents:"گروه بالادستی",parent:"واحد بالادستی",roles:"نقش‌ها",active:"وضعیت"};
function Changes({event,data}:{event:Audit;data:Directory}){
  function format(key:string,value:unknown) {
    if(typeof value==="boolean")return value?"فعال":"غیرفعال";
    if(Array.isArray(value))return value.map(v=>(key==="roles"?data.roles:data.groups).find(i=>i.id===v)?.name??count(v)).join("، ")||"ندارد";
    if(typeof value==="number")return data.units.find(u=>u.id===value)?.name??count(value);
    return String(value??"ندارد");
  }
  return <>{Object.keys(fields).filter(k=>k in event.current_value&&JSON.stringify(event.current_value[k])!==JSON.stringify(event.previous?.[k])).map(k=>
    <div key={k} className="id-change"><small>{fields[k]}</small>
      {event.previous&&<div><del><bdi>{format(k,event.previous[k])}</bdi></del></div>}
      <bdi>{format(k,event.current_value[k])}</bdi>
    </div>)}</>
}
export function IdentityDetails({data:d,tab,id,go,edit}:Props){
  const u=d.users.find(i=>i.id===id)!,g=d.groups.find(i=>i.id===id)!,r=d.roles.find(i=>i.id===id)!;
  const event=d.events.find(e=>e.id===id)!;
  const label=(t:Exclude<Tab,"events">,n:number)=>d[t].find(x=>x.id===n)?.name;
  const link=(t:Exclude<Tab,"events">,n:number)=><button key={n} className="id-link" onClick={()=>go(t,n)}>{label(t,n)}</button>;
  const links=(t:Exclude<Tab,"events">,ids:number[])=><div className="id-line">{ids.length?ids.map(i=>link(t,i)):<small>موردی ندارد</small>}</div>;
  const trail=(t:"groups"|"units",ids:number[])=><div className="id-trail">{ids.map((n,i)=><span key={n}>{i>0&&<span aria-hidden>←</span>}{link(t,n)}</span>)}</div>;
  const perms=(codes:string[])=>codes.map(code=><div key={code} className="id-permission">
    <span>{permission(code)}</span><bdi dir="ltr">{code}</bdi>
    {!d.enabled.includes(code.split(".")[0])&&<small>ماژول در این پروفایل فعال نیست</small>}
  </div>);
  return <section className="id-detail" aria-label="جزئیات انتخاب">
    <div className="id-strip"><div><small>{tab==="events"?"جزئیات تغییر":tab==="users"?"شناسنامه کاربر":"جزئیات "+noun[tab]}</small>
      <h2>{tab==="events"?event.current_value.name:label(tab,id)}</h2></div>
      {tab!=="roles"&&tab!=="events"&&<button className="textbtn" onClick={edit}>ویرایش {tab==="units"&&d.units.find(x=>x.id===id)?.parent===null?"سازمان":noun[tab]}</button>}
    </div>
    <div className="id-pad">
      {tab==="users"&&<>
        <div className="id-line"><bdi>{u.username}</bdi><span className={"badge "+(u.active?"good":"muted")}>{u.active?"فعال":"غیرفعال"}</span></div>
        <h3>جایگاه سازمانی</h3>{trail("units",unitPath(d.units,u.unit).map(x=>x.id))}
        <h3>عضویت مستقیم</h3>{links("groups",u.groups)}
        <h3>منشأ نقش‌ها</h3>
        {!u.active&&<p className="id-note">کاربر غیرفعال است. عضویت‌ها حفظ شده‌اند و هیچ مجوز مؤثری ندارد.</p>}
        {u.effective.blocked.length>0&&<><small>مسیر ارث‌بری در گروه غیرفعال متوقف شد</small>{links("groups",u.effective.blocked)}</>}
        {u.active&&!u.effective.grants.length&&<p className="fine">هیچ گروه فعالی نقشی به این کاربر نداده است.</p>}
        {u.effective.grants.map(a=><div className="id-grant" key={a.role}>
          {link("roles",a.role)}
          {!a.enabled&&<p className="id-note">ماژول مربوط در این پروفایل فعال نیست.</p>}
          {a.paths.map(path=><div key={path.join("-")}><small>{path.length===1?"از گروه مستقیم":"از گروه بالادستی"}</small>{trail("groups",path)}</div>)}
        </div>)}
        <h3>مجوزهای مؤثر در این پروفایل ({count(u.effective.permissions.length)})</h3>
        {u.effective.permissions.length?perms(u.effective.permissions):<p>بدون مجوز</p>}
      </>}
      {tab==="groups"&&<>
        {!g.active&&<p className="id-note">این گروه غیرفعال است و نقشی منتقل نمی‌کند.</p>}
        <h3>نقش‌های مستقیم این گروه</h3>{links("roles",g.roles)}
        <h3>گروه‌های بالادستی</h3>{links("groups",g.parents)}
        <h3>زیرگروه‌ها</h3>{links("groups",d.groups.filter(x=>x.parents.includes(id)).map(x=>x.id))}
        <h3>اعضای مستقیم</h3>{links("users",d.users.filter(x=>x.groups.includes(id)).map(x=>x.id))}
        <h3>اعضای مؤثر با احتساب زیرگروه‌ها</h3>{links("users",d.users.filter(x=>x.effective.groups.includes(id)).map(x=>x.id))}
      </>}
      {tab==="units"&&<>
        <h3>مسیر سازمانی</h3>{trail("units",unitPath(d.units,id).map(x=>x.id))}
        <h3>واحدهای زیرمجموعه</h3>{links("units",d.units.filter(x=>x.parent===id).map(x=>x.id))}
        <h3>کاربران این واحد</h3>{links("users",d.users.filter(x=>x.unit===id).map(x=>x.id))}
        <p className="fine">قرار گرفتن در یک واحد به‌تنهایی مجوز ایجاد نمی‌کند.</p>
      </>}
      {tab==="roles"&&<>
        <h3>مجوزهای پیشنهادی نقش</h3>{perms(r.permissions)}
        <h3>گروه‌های دارای این نقش</h3>{links("groups",d.groups.filter(x=>x.roles.includes(id)).map(x=>x.id))}
        <h3>کاربران دارای نقش فعال</h3>{links("users",d.users.filter(x=>x.effective.grants.some(a=>a.role===id&&a.enabled)).map(x=>x.id))}
        <p className="fine">برای تخصیص این نقش به کاربران، گروه آن‌ها را ویرایش کنید.</p>
      </>}
      {tab==="events"&&<>
        <small>مدیر محلی توسعه · {new Date(event.at).toLocaleString("fa-IR")}</small>
        <h3>دلیل {event.previous?"ویرایش":"ثبت"}</h3><p>{event.reason}</p>
        <h3>{event.previous?"مقادیر قبلی و جدید":"مقادیر ثبت‌شده"}</h3><Changes event={event} data={d}/>
        <p>رکورد فعلی {link(event.kind as Kind,event.target)}</p>
      </>}
      {tab!=="events"&&tab!=="roles"&&d.events.filter(e=>e.kind===tab&&e.target===id).slice(0,1).map(e=>
        <button key={e.id} className="id-last" onClick={()=>go("events",e.id)}>مشاهده آخرین تغییر · {new Date(e.at).toLocaleDateString("fa-IR")} ←</button>)}
    </div>
  </section>;
}
