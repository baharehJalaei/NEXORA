export type Named = {id:number; name:string};
export type Unit = Named & {parent:number|null};
export type Group = Named & {active:boolean; parents:number[]; roles:number[]};
export type Role = Named & {permissions:string[]; code:string};
export type Effective = {
  grants:{role:number;paths:number[][];enabled:boolean}[];
  permissions:string[]; groups:number[]; blocked:number[]; inactive:boolean;
};
export type User = Named & {username:string;unit:number;active:boolean;groups:number[];effective:Effective};
export type Kind = "users"|"groups"|"units";
export type Tab = Kind|"roles"|"events";
export type Audit = {
  id:number; at:string; actor:string; reason:string; kind:Kind; target:number;
  previous:Record<string,unknown>|null; current_value:Record<string,unknown> & Named;
};
export type Directory = {
  revision:number; users:User[]; groups:Group[]; units:Unit[]; roles:Role[];
  events:Audit[]; enabled:string[]; saved_id?:number;
};
export const count = (n:number)=>n.toLocaleString("fa-IR");
export const noun = {users:"کاربر",groups:"گروه",units:"واحد",roles:"نقش",events:"تغییر"};
export const tabs:Record<Tab,string> = {
  users:"کاربران", groups:"گروه‌ها", units:"ساختار سازمانی", roles:"نقش‌ها", events:"تاریخچه تغییرات"
};
export const permission = (code:string)=>({
  "soc.workspace.read":"مشاهده میز کار تحلیل امنیت",
  "soc.review":"بازبینی تحلیل امنیت",
  "pentest.workspace.read":"مشاهده میز کار ارزیابی",
  "pentest.finding.create":"ثبت یافته ارزیابی",
  "hardening.workspace.read":"مشاهده میز کار سخت‌سازی",
  "hardening.package.prepare":"آماده‌سازی بسته سخت‌سازی",
  "grc.workspace.read":"مشاهده میز کار ریسک و انطباق",
  "grc.risk.prepare":"تهیه پیش‌نویس ریسک",
  "grc.risk.review":"بررسی ریسک",
  "grc.evidence.prepare":"آماده‌سازی شواهد",
  "core.service.read":"مشاهده شناسنامه سرویس",
  "core.automation.read":"مشاهده خودکارسازی‌ها",
  "core.identity.read":"مشاهده ساختار هویت",
  "core.audit.read":"مشاهده سوابق ممیزی"
} as Record<string,string>)[code]??code;
export function unitPath(units:Unit[], id:number) {
  const path:Unit[]=[];
  let node=units.find(u=>u.id===id);
  while(node&&!path.includes(node)) {
    path.unshift(node);
    const parent:number|null=node.parent;
    node=units.find(u=>u.id===parent);
  }
  return path;
}
export async function request(key:string, path="", body?:unknown, edit=false):Promise<Directory>{
  const response=await fetch("/api/v1/identity"+path,{
    method:body?(edit?"PUT":"POST"):"GET", cache:"no-store",
    headers:{Authorization:"Bearer "+key,"Content-Type":"application/json"},
    body:body?JSON.stringify(body):undefined
  });
  const result=await response.json();
  if(!response.ok) throw new Error(typeof result.detail==="string"?result.detail:"اطلاعات فرم معتبر نیست. نام و دلیل تغییر را بررسی کنید.");
  return result;
}
