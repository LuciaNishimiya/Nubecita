import { bootstrapDefaultApp } from './app'

const app = await bootstrapDefaultApp()

export default {
  fetch: app.fetch,
  // Sin límite artificial de tamaño de cuerpo ni timeout de inactividad para archivos grandes
  maxRequestBodySize: Number.MAX_SAFE_INTEGER,
  idleTimeout: 0,
}
