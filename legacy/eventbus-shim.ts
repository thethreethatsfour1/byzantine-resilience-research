// LEGACY-SHIM. The original GossipBFT imported `EventBus` from '../../omega/OmegaEventBus', a module
// that does not exist in this repository (the file was lifted from a larger codebase). This is a
// plain in-process emitter so the original logic can execute in the witness tests.
import { EventEmitter } from 'node:events';

export const EventBus = new EventEmitter();
