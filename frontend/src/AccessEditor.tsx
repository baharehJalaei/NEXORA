import {useEffect,useRef,useState} from "react";
import {type Directory,type Item, type Position,type Policy,label,perm,name,message} from "./access-api";
export type Edit={kind:string;id?:number;context?:Record<string,unknown>};
const names:Record<string,string>={users:"کاربر",groups:"گروه دسترسی",positions:"سمت سازمانی",units:"واحد",roles:"نقش",policies:"سیاست دسترسی",organizations:"سازمان",account:"حساب ورود",capacity:"ظرفیت نقش",revoke:"لغو نشست",decision:"تصمیم درخواست",sample:"نمونه آزمایشی"};
export function AccessEditor({d,e,close,submit}:{d:Directory;e:Edit;close:()=>void;submit:(e:Edit,body:Record<string,unknown>)=>Promise<void>}){
  const [values,set]=useState<Record<string,unknown>>(()=>{const list=(d as unknown as Record<string,unknown>)[e.kind]; const row=Array.isArray(list)?list.find(i=>i.id===e.id):undefined;
    return {...({active:true,parent:null,unit:d.units[0]?.id,mode:"shared",capacity:null,groups:[],parents:[],roles:[],members:[],permissions:[],effect:"allow",resource:"*",field:"*",group_id:d.groups[0]?.id,permission:d.actions[0],method:"local",reason:""}),...e.context,...row,reason:""}});
  const [error,setError]=useState(""),[busy,setBusy]=useState(false);
  const el=useRef<HTMLDialogElement>(null);
  useEffect(()=>{el.current?.showModal()},[]);
  const v=(key:string)=>String(values[key]??"");
  const change=(key:string,value:unknown)=>set(old=>({...old,[key]:value,...(key==="permission"?{resource:"*",field:"*"}:{})}));
  const input=(key:string,title:string,props:React.InputHTMLAttributes<HTMLInputElement>={})=><label>{title}<input {...props} name={key} value={v(key)} onChange={ev=>change(key,ev.target.value)}/></label>;
  const select=(key:string,title:string,opts:{value:string|number|null;title:string}[],numeric=false)=><label>{title}<select name={key} value={v(key)} onChange={ev=>change(key,numeric?(ev.target.value?Number(ev.target.value):null):ev.target.value)}>{opts.map(o=><option key={String(o.value)} value={o.value??""}>{o.title}</option>)}</select></label>;
  const items=(arr:Item[],empty?:string)=>[...(empty?[{value:null,title:empty}]:[]),...arr.map(i=>({value:i.id,title:i.name}))];
  const checks=(key:string,title:string,arr:Item[])=> <fieldset><legend>{title}</legend><div className="check-list">{arr.length?arr.map(i=><label key={i.id} className="check"><input type="checkbox" checked={(values[key] as number[]).includes(i.id)} onChange={ev=>change(key,ev.target.checked?[...(values[key] as number[]),i.id]:(values[key] as number[]).filter(n=>n!==i.id))}/>{i.name}</label>):<small>موردی تعریف نشده</small>}</div></fieldset>;
  const isActive=<label className="check"><input type="checkbox" checked={Boolean(values.active)} onChange={ev=>change("active",ev.target.checked)}/>فعال</label>;
  const title=(e.id&&["users","groups","positions","units","roles","policies"].includes(e.kind)?"ویرایش ":"")+names[e.kind];
  const code=v("permission"),domain=code.split(".")[1], fields=(code.endsWith(".create")?[]:d.fields[domain]??[]).filter(f=>!code.endsWith(".edit")||f==="owner_role");
  async function save(ev:React.FormEvent){
    ev.preventDefault();setBusy(true);setError("");
    try{
      const k=e.kind, base={revision:d.revision,reason:v("reason").trim()};
      const cap=values.capacity==null||v("capacity")===""?null:Number(values.capacity);
      const pick=(keys:string[])=>Object.fromEntries(keys.map(key=>[key,values[key]]));
      const body= k==="sample"||k==="revoke"?base:k==="account"?{...base,method:v("method"),password:values.method==="local"?v("password"):null}:k==="capacity"?{...base,capacity:cap}:
        k==="decision"?{...base,approve:Boolean(values.approve)}:
        {...base,...(k==="organizations"?pick(["name","code"]):k==="units"?pick(["name","parent"]):k==="users"?pick(["name","username","unit","active","groups"]):k==="groups"?pick(["name","active","parents","roles"]):k==="positions"?{...pick(["name","unit","parent","mode","active","members","groups"]),capacity:values.mode==="shared"?cap:1}:k==="roles"?pick(["name","permissions"]):pick(["name","group_id","effect","permission","resource","field","active"]))};
      await submit(e,body);
    }catch(err){setError(message(err));setBusy(false)}
  }
  return <dialog ref={el} className="edit-dialog" onCancel={ev=>{ev.preventDefault();if(!busy)close()}}><form onSubmit={save}>
    <div className="dialog-head"><div><small>{d.organization.name}</small><h2>{title}</h2></div><button type="button" disabled={busy} onClick={close}>×</button></div>
    <div className="dialog-body">
      {["users","groups","positions","units","roles","policies","organizations"].includes(e.kind)&&input("name","نام",{required:true,minLength:2,maxLength:100,autoFocus:true})}
      {e.kind==="organizations"&&input("code","کد مستقل سازمان",{dir:"ltr",required:true,pattern:"[a-z][a-z0-9_\\-]{1,39}",placeholder:"customer_b"})}
      {e.kind==="units"&&select("parent","واحد بالادست",items(d.units.filter(u=>u.id!==e.id), "ریشه سازمان"),true)}
      {e.kind==="users"&&<>{input("username","نام کاربری",{dir:"ltr",required:true,pattern:"[A-Za-z0-9][A-Za-z0-9_.\\-]{2,47}"})}{select("unit","واحد سازمانی",items(d.units),true)}{checks("groups","گروه‌های مستقیم",d.groups)}{isActive}</>}
      {e.kind==="groups"&&<>{checks("parents","گروه‌های بالادست",d.groups.filter(g=>g.id!==e.id))}{checks("roles","نقش‌های مستقیم",d.roles)}{isActive}</>}
      {e.kind==="positions"&&<>{select("unit","واحد سازمانی",items(d.units),true)}{select("parent","سمت بالادستی (گزارش به)",items(d.positions.filter(p=>p.id!==e.id),"بدون بالادست"),true)}
        {select("mode","نوع انتصاب",[{value:"shared",title:"چندنفره با ظرفیت انتخابی"},{value:"single",title:"تک‌نفره (فرد می‌تواند سمت دیگری داشته باشد)"},{value:"exclusive",title:"یک‌به‌یک (انتصاب انحصاری فرد)"}])}
        {values.mode==="shared"?input("capacity","ظرفیت مجاز سمت (خالی = بدون محدودیت)",{type:"number",min:1,max:100000}):<div className="inline-note">ظرفیت این سمت یک نفر است.{values.mode==="exclusive"?" فرد نمی‌تواند هم‌زمان در سمت فعال دیگری منصوب باشد.":""}</div>}
        {checks("members","متصدیان سمت",d.users.map(u=>({...u,name:u.name+(u.active?"":" (غیرفعال)")})))}{checks("groups","گروه‌های دسترسی وابسته به سمت",d.groups)}{isActive}
      </>}
      {e.kind==="roles"&&<fieldset><legend>مجوزهای نقش</legend><div className="check-list">{d.actions.map(p=><label className="check" key={p}><input type="checkbox" checked={(values.permissions as string[]).includes(p)} onChange={ev=>change("permissions",ev.target.checked?[...(values.permissions as string[]),p]:(values.permissions as string[]).filter(x=>x!==p))}/>{perm(p)}</label>)}</div></fieldset>}
      {e.kind==="policies"&&<>{select("group_id","گروه مشمول سیاست",items(d.groups),true)}{select("permission","عملیات",d.actions.map(p=>({value:p,title:perm(p)})))}{select("effect","نوع سیاست",[{value:"allow",title:"اجازه"},{value:"deny",title:"منع (اولویت بالاتر)"}])}
      {select("resource","دامنه رکورد",[{value:"*",title:"همه رکوردها"},...(code.endsWith(".create")?[]:d.resources[domain]??[]).map(r=>({value:r,title:r}))])}
      {select("field","دامنه فیلد",[{value:"*",title:"همه فیلدهای قابل اعمال"},...fields.map(f=>({value:f,title:d.field_labels?.[domain]?.[f]||label(f)}))])}{isActive}</>}
      {e.kind==="account"&&<><p>{name(d.users,e.id??null)}</p>{select("method","روش ورود",[{value:"local",title:"محلی"},{value:"ldap",title:"دایرکتوری سازمانی (LDAP)"},{value:"disabled",title:"مسدود"}])}{values.method==="local"&&input("password","گذرواژه موقت (حداقل ۱۲ نویسه)",{type:"password",required:true,minLength:12,maxLength:128,autoComplete:"new-password"})}<small>نشست‌های قبلی لغو می‌شوند. حساب محلی باید در اولین ورود گذرواژه را تغییر دهد.</small></>}
      {e.kind==="capacity"&&<><p>نقش {name(d.roles,e.id??null)}</p>{input("capacity","حداکثر تعداد افراد دارای نقش (خالی = بدون محدودیت)",{type:"number",min:1,max:100000})}<small>شمارش افراد یکتا شامل نقش ارثی از گروه و سمت است.</small></>}
      {e.kind==="decision"&&<div className="inline-note">{values.approve?"تأیید عضویت و اعطای دسترسی":"رد درخواست عضویت"} • درخواست {e.id}</div>}
      {e.kind==="revoke"&&<div className="inline-note">نشست انتخاب‌شده بلافاصله لغو خواهد شد.</div>}
      {e.kind==="sample"&&<div className="inline-note">سازمان و کاربران و دو سمت ساختگی ایجاد می‌شود. فقط سازمان خالی پذیرفته می‌شود.</div>}
      {input("reason","دلیل ثبت یا تغییر",{required:true,minLength:3,maxLength:240,placeholder:"شرح تغییر برای تاریخچه ممیزی"})}
      {error&&<div className="alert error" role="alert">{error}</div>}
    </div><div className="dialog-footer"><button type="button" disabled={busy} onClick={close}>انصراف</button><button type="submit" className="primary" disabled={busy}>{busy?"در حال ثبت…":"ثبت تغییرات"}</button></div>
  </form></dialog>
}
