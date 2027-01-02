import * as __orig from "./index.mjs";
import { wrapPluginModule } from "./wrap-chrome-oauth.mjs";
const __wrapped = wrapPluginModule(__orig, { namespace: "accio" });
export const AccioGlobalPlugin = __wrapped["AccioGlobalPlugin"];
export const AccioPlugin = __wrapped["AccioPlugin"];
export const PROVIDER = __wrapped["PROVIDER"];
export const PROVIDER_GLOBAL = __wrapped["PROVIDER_GLOBAL"];
if (typeof __wrapped.default === "function") { /* handled below */ }
export default __wrapped.default;
