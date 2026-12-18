// JavaScript built-ins supported by the script checker. No Node globals.
declare const JSON: { stringify(x: unknown, replacer?: ((k:string,v:any)=>unknown)|null, space?: number|string): string; parse(s:string):any }
declare const globalThis: GlobalThis
declare const Math: MathAPI
interface MathAPI {
  readonly E:number
  readonly LN2:number
  readonly LN10:number
  readonly LOG2E:number
  readonly LOG10E:number
  readonly PI:number
  readonly SQRT1_2:number
  readonly SQRT2:number
  min(...xs:number[]):number
  max(...xs:number[]):number
  hypot(...xs:number[]):number
  random():number
  pow(x:number,y:number):number
  imul(x:number,y:number):number
  atan2(y:number,x:number):number
  abs(x:number):number
  acos(x:number):number
  acosh(x:number):number
  asin(x:number):number
  asinh(x:number):number
  atan(x:number):number
  atanh(x:number):number
  cbrt(x:number):number
  ceil(x:number):number
  clz32(x:number):number
  cos(x:number):number
  cosh(x:number):number
  exp(x:number):number
  expm1(x:number):number
  floor(x:number):number
  fround(x:number):number
  log(x:number):number
  log10(x:number):number
  log1p(x:number):number
  log2(x:number):number
  round(x:number):number
  sign(x:number):number
  sin(x:number):number
  sinh(x:number):number
  sqrt(x:number):number
  tan(x:number):number
  tanh(x:number):number
  trunc(x:number):number
}
interface Numeric {
  toFixed(digits?:number):string
  toPrecision(precision?:number):string
  toExponential(digits?:number):string
  toLocaleString():string
  valueOf():number
}
interface NumberStatics {
  readonly EPSILON:number
  readonly MAX_SAFE_INTEGER:number
  readonly MIN_SAFE_INTEGER:number
  readonly MAX_VALUE:number
  readonly MIN_VALUE:number
  readonly POSITIVE_INFINITY:number
  readonly NEGATIVE_INFINITY:number
  readonly NaN:number
  isFinite(x:unknown):boolean
  isNaN(x:unknown):boolean
  isInteger(x:unknown):boolean
  isSafeInteger(x:unknown):boolean
  parseInt(s:string,radix?:number):number
  parseFloat(s:string):number
}
interface StringStatics {
  fromCharCode(...codes:number[]):string
  fromCodePoint(...codes:number[]):string
}
interface BigIntStatics {
  asIntN(bits:number,value:bigint):bigint
  asUintN(bits:number,value:bigint):bigint
}
declare function parseFloat(s:string):number
declare function isNaN(x:unknown):boolean
declare function isFinite(x:unknown):boolean
declare const Object: {isFrozen(x:unknown):boolean; keys(o:{}):string[]; values(o:unknown):unknown[]; entries(o:unknown):any[][]; getOwnPropertyNames(o:unknown):string[]; getPrototypeOf(o:unknown):any }
declare const Date: {now():number}
declare const Array: {isArray(x:unknown):boolean; from<U>(x:unknown, map?:(v:any,i:number)=>U):U[]; of<T>(...items:T[]):T[]}
declare function BigInt(x:string|number|bigint|boolean):bigint
declare function String(x?:unknown):string
declare function Boolean(x?:unknown):boolean
declare function Number(x?:unknown):number
declare function parseInt(s:string, radix?:number):number
declare function Error(message?:string):Error
interface Error {name:string;message:string;stack?:string}
interface RegExp {test(x:string):boolean}
interface Map<K,V> {get(key:K):V|undefined; set(key:K,value:V):this; has(key:K):boolean; size:number}
interface Text {
  match(pattern:RegExp|string):string[]|null
  length:number
  includes(s:string,start?:number):boolean
  startsWith(s:string,start?:number):boolean
  endsWith(s:string,end?:number):boolean
  slice(start?:number,end?:number):string
  substring(start:number,end?:number):string
  split(sep?:string|RegExp,limit?:number):string[]
  trim():string
  trimStart():string
  trimEnd():string
  lastIndexOf(s:string,start?:number):number
  repeat(n:number):string
  padEnd(n:number,fill?:string):string
  replace(pattern:string|RegExp, replacement:string|((match:string,...args:any[])=>string)):string
  replaceAll(pattern:string|RegExp, replacement:string|((match:string,...args:any[])=>string)):string
  at(i:number):string|undefined
  charAt(i:number):string
  codePointAt(i:number):number|undefined
  search(pattern:string|RegExp):number
  concat(...parts:string[]):string
  localeCompare(other:string):number
  valueOf():string
  [index:number]:string
  padStart(n:number, fill?:string):string
  toLowerCase():string
  toUpperCase():string
  charCodeAt(i:number):number
  indexOf(s:string,start?:number):number
}
interface List<T> {
  length:number
  map<U>(f:(v:T,i:number,a:T[])=>U):U[]
  forEach(f:(v:T,i:number,a:T[])=>void):void
  filter(f:(v:T,i:number,a:T[])=>unknown):T[]
  find(f:(v:T,i:number,a:T[])=>unknown):T|undefined
  some(f:(v:T,i:number,a:T[])=>unknown):boolean
  push(...vs:T[]):number
  pop():T|undefined
  slice(start?:number,end?:number):T[]
  includes(v:T,start?:number):boolean
  lastIndexOf(v:T,start?:number):number
  splice(start:number,deleteCount?:number,...items:T[]):T[]
  copyWithin(target:number,start:number,end?:number):T[]
  reduce(f:(acc:T,v:T,i:number,a:T[])=>T,initial?:T):T
  reduceRight(f:(acc:T,v:T,i:number,a:T[])=>T,initial?:T):T
  flat(depth?:number):any[]
  join(sep?:string):string
  [index:number]:T
}
interface Set<T> {add(v:T):this; has(v:T):boolean; size:number}
declare function DataView(buffer: unknown, offset?: number, length?: number): DataView
interface DataView {
  getUint16(offset:number, littleEndian?:boolean):number
  getUint32(offset:number, littleEndian?:boolean):number
  getBigUint64(offset:number, littleEndian?:boolean):bigint
}
declare const Infinity: number, NaN: number
declare function RangeError(message?:string): Error
declare function TypeError(message?:string): Error
declare const Reflect: {apply(f:unknown, receiver:unknown, args:unknown[]):any;  ownKeys(x:object): (string|symbol)[]; get(x:object,key:string):any; set(x:object,key:string,value:unknown):boolean; has(x:object,key:string):boolean; }
declare const Uint8Array: {from(a:number[]|Uint8Array):Uint8Array;of(...a:number[]):Uint8Array}
declare const Promise: PromiseConstructor
interface PromiseConstructor {
  resolve<T>(x?:T):Promise<T>
  reject(e?:unknown):Promise<never>
  all<T>(xs:T[]):Promise<T[]>
  race<T>(xs:T[]):Promise<T>
  any<T>(xs:T[]):Promise<T>
  allSettled<T>(xs:T[]):Promise<PromiseSettledResult<T>[]>
}
type PromiseSettledResult<T> = {status:"fulfilled", value:T} | {status:"rejected", reason:unknown}
interface Promise<T> {
  then<U>(fn:(v:T)=>U, rejected?:(e:unknown)=>unknown):Promise<U>
  catch<U>(fn:(e:unknown)=>U):Promise<T|U>
  finally(fn:()=>void):Promise<T>
}
interface AbortController {readonly signal:AbortSignal; abort(reason?:unknown):void}
interface List<T> {
  flatMap<U>(fn:(v:T,i:number,a:T[])=>U[]):U[]
  fill(value:T,start?:number,end?:number):T[]
  every(f:(v:T,i:number,a:T[])=>unknown):boolean
  reverse():T[]
  sort(f?:(a:T,b:T)=>number):T[]
  indexOf(v:T,start?:number):number
  shift():T|undefined
  unshift(...v:T[]):number
  at(index:number):T|undefined
  findIndex(f:(v:T,i:number,a:T[])=>unknown):number
  concat(...values:(T|T[])[]):T[]
}
interface Uint8Array {
  readonly byteLength:number
  readonly byteOffset:number
  readonly buffer:ArrayBuffer
  subarray(start?:number,end?:number):Uint8Array
  slice(start?:number,end?:number):Uint8Array
  fill(n:number):Uint8Array
  set(a:number[]|Uint8Array,start?:number):void
}
