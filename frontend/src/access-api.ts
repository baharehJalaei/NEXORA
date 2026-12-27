import {permission as oldPermission} from "./directory";
export type Item={id:number;name:string}
export type Unit=Item&{parent:number|null};
export type Group=Item&{active:boolean;parents:number[];roles:number[]};
export type Role=Item&{code:string;permissions:string[];builtin:boolean;capacity:number|null;used:number};
export type Position=Item&{unit:number;parent:number|null;active:boolean;mode:"shared"|"single"|"exclusive";capacity:number|null;members:number[];groups:number[]};
export type Policy=Item&{group_id:number;permission:string;effect:"allow"|"deny";resource:string;field:string;active:boolean};
export type Effective={groups:number[];grants:{role:number;paths:number[][];enabled:boolean}[];permissions:string[];role_permissions:string[];blocked:number[];positions:number[];mapped:number[];policies:Policy[];inactive:boolean;enabled:string[]};
export type Person=Item&{username:string;unit:number;active:boolean;groups:number[];method:"disabled"|"local"|"ldap";must_change:boolean;effective:Effective;};
export type Organization=Item&{code:string};
export type Entry={id:number;at:string;actor:string;kind:string;target:number;reason:string;previous:Record<string,unknown>|null;current_value:Record<string,unknown>;};
export type RequestItem={id:number;person:number;group_id:number;reason:string;created:string;state:string;reviewer:string|null;decision_reason:string|null};
export type SessionItem={id:number;person:number;created:string;last_seen:string};
export type Directory={organization:Organization;organizations:Organization[];bootstrap:boolean;units:Unit[];positions:Position[];users:Person[];groups:Group[];roles:Role[];policies:Policy[];revision:number;events:Entry[];enabled:string[];actions:string[];resources:Record<string,string[]>;fields:Record<string,string[]>;field_labels:Record<string,Record<string,string>>;requests:RequestItem[];sessions:SessionItem[];logins:{id:number;at:string;actor:string;action:string;subject:string}[];ldap:{state:string;host?:string;port?:number;domain?:string;groups?:Record<string,number>};saved_id?:number;};
export type Session={user:number;name:string;org:string;username:string;admin:boolean;method:string;must_change:boolean;permissions:string[];sessions:SessionItem[];session:number};
export type Health={version:string;profile:string;identity_admin:boolean;auth:string;database:{status:string;schema_version:number|null};};
export const fa=(n:number)=>n.toLocaleString("fa-IR");
export const when=(s:string)=>new Date(s).toLocaleString("fa-IR");
export const perm=(s:string)=>({"core.process.read":"مشاهده فرایند","core.process.create":"ایجاد فرایند","core.process.write":"مدیریت فرایند","core.risk.read":"مشاهده ریسک","core.risk.create":"ایجاد ریسک","core.risk.write":"ویرایش ریسک","core.asset.create":"ثبت دارایی","core.asset.write":"ویرایش شناسنامه دارایی","core.service.create":"ثبت سرویس","core.service.write":"ویرایش شناسنامه سرویس","core.asset.read":"مشاهده دارایی","core.asset.edit":"تغییر مالک دارایی","core.service.edit":"تغییر مالک سرویس","core.identity.manage":"مدیریت هویت سازمان","core.identity.read":"مشاهده ساختار هویت"} as Record<string,string>)[s]||oldPermission(s);
export const label=(s:string)=>({name:"نام",username:"شناسه کاربری",unit:"واحد",parent:"بالادست",mode:"نوع انتصاب",capacity:"ظرفیت",members:"متصدیان",groups:"گروه‌ها",roles:"نقش‌ها",active:"فعال",method:"روش ورود",permission:"مجوز",effect:"اثر",resource:"رکورد",field:"فیلد",state:"وضعیت",owner_role:"مالک",status:"وضعیت",criticality:"حیاتی بودن",category:"دسته",ip:"نشانی شبکه",service_ids:"سرویس‌های مرتبط",code:"کد",group_id:"گروه",person:"کاربر",permissions:"مجوزها",parents:"گروه‌های بالادست",local:"محلی",ldap:"دایرکتوری",disabled:"غیرفعال",shared:"چندنفره",single:"تک‌نفره",exclusive:"یک‌به‌یک",allow:"اجازه",deny:"منع",pending:"در انتظار",approved:"تأییدشده",rejected:"ردشده",issued:"کد صادر شده",expired:"منقضی",used:"تکمیل بازیابی",cancelled:"لغو شده",recovery_requested:"درخواست بازیابی",recovery_issued:"صدور کد بازیابی",recovery_rejected:"رد بازیابی",recovery_completed:"تکمیل بازیابی",login:"ورود موفق",login_failed:"ورود ناموفق",directory_error:"خطای دایرکتوری",logout:"خروج",password:"تغییر رمز",revoke_others:"لغو نشست‌ها",units:"واحدها",positions:"سمت‌ها",users:"کاربران",accounts:"حساب",policies:"سیاست‌ها",role_capacity:"ظرفیت نقش",requests:"درخواست‌ها",sessions:"نشست‌ها",organizations:"سازمان‌ها",record_owner:"مالک رکورد",asset:"دارایی",service:"سرویس",core:"هسته",soc:"تحلیل امنیت",grc:"حاکمیت و ریسک",hardening:"سخت‌سازی",pentest:"آزمون نفوذ",integrated:"یکپارچه",ready:"آماده",migration_required:"نیازمند ارتقا",schema_mismatch:"ناسازگاری ساختار",not_configured:"پیکربندی نشده",unavailable:"در دسترس نیست","*":"همه"} as Record<string,string>)[s]??s;
export class ApiError extends Error{status:number;constructor(status:number,msg:string){super(msg);this.status=status;}}
export async function api<T>(path:string,method="GET",body?:unknown,key="",org=""):Promise<T>{
  const response=await fetch("/api/v1/"+path,{method,cache:"no-store",credentials:"same-origin",headers:{"X-Nexora":"1","Content-Type":"application/json",...(key?{"Authorization":"Bearer "+key}:{}),...(org?{"X-Organization":org}:{})},body:body===undefined?undefined:JSON.stringify(body)});
  const data=await response.json().catch(()=>({}));
  if(!response.ok)throw new ApiError(response.status,typeof data.detail==="string"?data.detail:"درخواست انجام نشد.");
  return data;
}
export const message=(e:unknown)=>e instanceof Error?e.message:"خطای ارتباط با سرور";
export const name=(items:Item[],id:number|null)=>items.find(i=>i.id===id)?.name??"—";
