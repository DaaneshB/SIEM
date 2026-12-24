/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Set only by the preview build; gates the sample-data fetch shim. */
  readonly VITE_MOCK?: string;
}
interface ImportMeta {
  readonly env: ImportMetaEnv;
}
