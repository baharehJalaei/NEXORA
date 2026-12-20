import {useEffect, useRef, useState} from "react";
import {type Directory, type Kind, type Named, noun, unitPath} from "./directory";

export type Editor = {kind:Kind|"sample";id?:number};
type Props = {
  editor:Editor; data:Directory; close:()=>void;
  save:(payload:Record<string,unknown>)=>Promise<void>;
};

function Checks({title,field,items,selected}:{title:string;field:string;items:Named[];selected:number[]}){
  return <fieldset><legend>{title}</legend><div className="id-checks">
    {items.map(item=><label key={item.id}>
      <input type="checkbox" name={field} value={item.id} defaultChecked={selected.includes(item.id)}/>
      {item.name}{"active" in item&&!item.active&&" (غیرفعال)"}
    </label>)}
    {!items.length&&<small>گزینه‌ای برای انتخاب وجود ندارد.</small>}
  </div></fieldset>;
}

export function IdentityForm({editor:{kind,id}, data, close, save}:Props) {
  const dialog=useRef<HTMLDialogElement>(null);
  const [busy,setBusy]=useState(false),[error,setError]=useState("");
  useEffect(()=>{const el=dialog.current!;el.showModal();return ()=>el.close()},[]);
  const unit=data.units.find(u=>u.id===id), user=data.users.find(u=>u.id===id);
  const group=data.groups.find(g=>g.id===id);
  const item=kind==="users"?user:kind==="groups"?group:unit;
  const root=kind==="units"&&(!data.units.length||unit?.parent===null);
  const title=kind==="sample"?"ایجاد سناریوی نمونه":(id?"ویرایش ":"ثبت ")+(root?"سازمان":noun[kind]);
  async function submit(event:React.FormEvent<HTMLFormElement>){
    event.preventDefault();
    const form=new FormData(event.currentTarget);
    const value=(field:string)=>String(form.get(field)??"").trim();
    const ids=(field:string)=>form.getAll(field).map(Number);
    const reason=value("reason"),name=value("name");
    if((kind!=="sample"&&name.length<2)||reason.length<3){
      setError("نام باید حداقل دو حرف و دلیل تغییر حداقل سه حرف داشته باشد.");return;
    }
    const change:Record<string,unknown>={reason,revision:data.revision};
    if(kind!=="sample")change.name=name;
    if(kind==="units")change.parent=root?null:Number(value("unit"));
    if(kind==="users"||kind==="groups")change.active=form.has("active");
    if(kind==="users")Object.assign(change,{username:value("username"),groups:ids("groups"),unit:Number(value("unit"))});
    if(kind==="groups")Object.assign(change,{roles:ids("roles"),parents:ids("parents")});
    setBusy(true);setError("");
    try{await save(change)}
    catch(e){setError(e instanceof Error?e.message:"ذخیره انجام نشد.");setBusy(false)}
  }
  return <dialog ref={dialog} className="id-dialog" aria-label={title} onCancel={e=>{e.preventDefault();if(!busy)close()}}>
    <form onSubmit={submit}>
      <div className="id-strip"><h2>{title}</h2><button type="button" disabled={busy} onClick={close} aria-label="بستن فرم">×</button></div>
      <div className="id-body">
        {kind==="sample"?<div>
          <p>یک سازمان، یک واحد، دو گروه و دو کاربر ساختگی ثبت می‌شود. از این داده‌ها برای آزمون عضویت و لغو دسترسی استفاده کنید.</p>
          <p className="id-note">کاربر آزمایشی اول عضو شیفت صبح است و نقش «تحلیلگر امنیت» را از گروه بالادستی می‌گیرد.</p>
        </div>:<>
          <label>نام {root?"سازمان":noun[kind]}{kind==="users"&&" (نمایشی)"}
            <input autoFocus required autoComplete="off" name="name" minLength={2} maxLength={100} defaultValue={item?.name}/>
          </label>
          {kind==="users"&&<label>شناسه کاربری
            <input dir="ltr" name="username" required autoComplete="off" minLength={3} maxLength={48}
              placeholder="demo.operator" pattern="[a-zA-Z0-9][a-zA-Z0-9_.\-]{2,47}" defaultValue={user?.username}/>
            <small>۳ تا ۴۸ نویسه لاتین، عدد، نقطه، خط تیره یا زیرخط. با حرف یا عدد شروع شود.</small>
          </label>}
          {(kind==="users"||kind==="units"&&!root)&&<label>{kind==="units"?"واحد بالادستی":"واحد سازمانی"}
            <select name="unit" required defaultValue={(kind==="users"?user?.unit:unit?.parent)??data.units[0].id}>
              {data.units.map(u=>unitPath(data.units,u.id)).filter(path=>kind==="users"||!path.some(n=>n.id===id)).map(path=>
                <option key={path.at(-1)!.id} value={path.at(-1)!.id}>{path.map(n=>n.name).join(" / ")}</option>)}
            </select>
          </label>}
          {kind==="users"&&<Checks title="عضویت مستقیم در گروه‌ها" field="groups" items={data.groups} selected={user?.groups??[]}/>}
          {kind==="groups"&&<>
            <Checks title="گروه‌های بالادستی" field="parents" items={data.groups.filter(g=>g.id!==id)} selected={group?.parents??[]}/>
            <small>اعضای این گروه، نقش‌های گروه‌های بالادستی فعال را هم می‌گیرند.</small>
            <Checks title="نقش‌های مستقیم این گروه" field="roles" items={data.roles} selected={group?.roles??[]}/>
          </>}
          {(kind==="users"||kind==="groups")&&<label className="id-active">
            <input type="checkbox" name="active" defaultChecked={(kind==="users"?user:group)?.active??true}/>
            {noun[kind]} فعال است</label>}
        </>}
        <label>دلیل تغییر
          <input required name="reason" autoComplete="off" minLength={3} maxLength={240} placeholder="برای ثبت در تاریخچه"
            defaultValue={kind==="sample"?"آزمون ارث‌بری نقش در داده ساختگی":""}/>
        </label>
        {error&&<div className="error" role="alert">{error}</div>}
      </div>
      <div className="id-strip"><small>فقط از داده ساختگی استفاده کنید.</small>
        <div className="id-line"><button type="button" disabled={busy} onClick={close}>انصراف</button>
        <button type="submit" className="id-primary" disabled={busy}>{busy?"در حال ثبت…":kind==="sample"?"ایجاد نمونه":"ذخیره تغییرات"}</button></div>
      </div>
    </form>
  </dialog>
}
