import {useState} from "react";
import {type Directory,type User,type Effective,type Tab,permission} from "./directory";

type Props={data:Directory;user:User;accessKey:string;go:(tab:Tab,id:number)=>void};

export function PermissionCheck({data,user,accessKey,go}:Props){
  const codes=Array.from(new Set(data.roles.flatMap(role=>role.permissions)));
  const [code,choose]=useState(user.effective.permissions[0]??codes[0]);
  const [checked,show]=useState<Effective|null>(null);
  const [busy,wait]=useState(false),[error,setError]=useState("");
  async function check(){
    wait(true);show(null);setError("");
    try{
      const response=await fetch("/api/v1/identity/users/"+user.id+"/effective",{
        headers:{Authorization:"Bearer "+accessKey},cache:"no-store"
      });
      if(!response.ok){setError("بررسی انجام نشد. کلید مدیریت و وضعیت پایگاه داده را بررسی کنید.");return}
      const result=await response.json();
      if(result.revision!==data.revision){
        setError("عضویت‌ها تغییر کرده‌اند. صفحه را به‌روزرسانی و دوباره بررسی کنید.");return;
      }
      show(result);
    }catch{setError("پاسخی از سرور دریافت نشد.")}finally{wait(false)}
  }
  const allowed=checked?.permissions.includes(code);
  const grants=checked?.grants.filter(a=>data.roles.some(r=>r.id===a.role&&r.permissions.includes(code)))??[];
  const reason=checked?.inactive?"این حساب غیرفعال است.":
    !data.enabled.includes(code.split(".")[0])?"ماژول مربوط در این اجرا فعال نیست.":
    !user.groups.length?"کاربر عضو هیچ گروهی نیست.":
    "مجوز انتخاب‌شده از هیچ مسیر فعالی به این کاربر نمی‌رسد.";
  return <section className="id-check" aria-label="آزمون مجوز">
    <div className="id-strip"><h2>آزمون مجوز</h2><small>پیش‌نمایش برای {user.name}</small></div>
    <div className="id-pad">
      <div className="id-line"><select aria-label="مجوز مورد بررسی" value={code} disabled={busy}
        onChange={e=>{choose(e.target.value);show(null);setError("")}}>
        {codes.map(c=><option key={c} value={c}>{permission(c)}</option>)}
      </select>
      <button disabled={busy} onClick={check}>{busy?"در حال بررسی…":"بررسی مجوز"}</button></div>
      {!checked&&!error&&<p className="fine">یک مجوز را انتخاب کنید تا نتیجه محاسبه سرور و دلیل آن را ببینید. عملیات انتخاب‌شده اجرا نمی‌شود.</p>}
      {error&&<p role="alert" className="error">{error}</p>}
      {checked&&<div role="status">
        <p><span className={"badge "+(allowed?"good":"muted")}>{allowed?"مجوز دارد":"مجوز ندارد"}</span>
        {" "}{permission(code)}</p>
        {!allowed&&<p>{reason}</p>}
        {!allowed&&checked.blocked.length>0&&<div className="id-line">گروه‌های غیرفعال
          {checked.blocked.map(id=><button key={id} className="id-link" onClick={()=>go("groups",id)}>{data.groups.find(g=>g.id===id)?.name}</button>)}
        </div>}
        {allowed&&grants.map(grant=>grant.paths.map(path=><div className="id-route" key={grant.role+"-"+path.join("-")}>
          {path.map((id,i)=><div key={id}>
            <button onClick={()=>go("groups",id)}><small>{i?"گروه بالادستی":"عضویت مستقیم"}</small>{data.groups.find(g=>g.id===id)?.name}</button>
            <span aria-hidden>←</span>
          </div>)}
          <button onClick={()=>go("roles",grant.role)}><small>نقش مؤثر</small>{data.roles.find(r=>r.id===grant.role)?.name}</button>
        </div>))}
      </div>}
    </div>
  </section>;
}
