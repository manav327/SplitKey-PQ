import { createStore } from "idb-keyval";

/** Single IndexedDB database for all local-only SplitKey PQ device state. */
export const splitKeyStore = createStore("splitkey-pq", "device-state");
