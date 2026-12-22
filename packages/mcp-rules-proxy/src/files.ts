// The files of a rules folder: whole-file replacement, synced appends, and the lock of its one live front.
import { randomBytes } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  linkSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";

function synced(path: string, flags: string, text?: string) {
  const fd = openSync(path, flags, 0o600);
  try {
    if (text !== undefined) writeFileSync(fd, text);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Review round 1b M1: a plain write let a second process read half a file. A reader, and a crash at any point,
 * finds the old text or the new one.
 */
export function replaceFile(path: string, text: string) {
  const tmp = `${path}.tmp-${process.pid}`;
  synced(tmp, "w", text);
  renameSync(tmp, path);
  synced(dirname(path), "r");
}

export const appendSynced = (path: string, text: string) => synced(path, "a", text);

export class FrontRunning extends Error {
  readonly code = "RULES_FRONT_RUNNING";
  constructor(holder: string, file: string) {
    super(`another rules front (pid ${holder}) is running on this rules folder: ${file}`);
  }
}

const LOCK = /^front\.lock\.([1-9][0-9]{0,14})$/;
const RELEASED = "0";

function alive(holder: string): boolean {
  if (holder === RELEASED) return false;
  // Text that is no pid was written by no front: the owner reads the refusal and removes the file.
  if (!/^[1-9][0-9]{0,9}$/.test(holder)) return true;
  try {
    process.kill(Number(holder), 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

type Lock = { gen: number; file: string; holder: string };

function locks(dir: string): Lock[] {
  return readdirSync(dir)
    .map((name) => ({ name, gen: Number(LOCK.exec(name)?.[1]) }))
    .filter(({ gen }) => gen > 0)
    .sort((a, b) => b.gen - a.gen)
    .map(({ name, gen }) => ({ gen, file: join(dir, name), holder: "" }));
}

/** The newest lock and who wrote it, or undefined when the folder has had no front. */
function newest(dir: string): Lock | undefined {
  for (;;) {
    const [top] = locks(dir);
    if (!top) return undefined;
    try {
      return { ...top, holder: readFileSync(top.file, "utf8") };
    } catch (err) {
      // A newer front removed it between the listing and the read: list again.
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
  }
}

const mine = new Set<string>();
function release(file: string) {
  const tmp = `${file}.tmp-${process.pid}`;
  try {
    writeFileSync(tmp, RELEASED, { mode: 0o600 });
    renameSync(tmp, file);
  } catch {}
}

/**
 * Makes this process the one front of `dir` until it exits, or throws `FrontRunning`. Locks are numbered: a front
 * takes over a dead front's lock by linking the next number, which one process only can do, and the newest lock is
 * never removed, so two fronts that find the same dead lock cannot both take it. An unlink-and-recreate of one
 * lock file lets the second remove the first one's new lock.
 */
export function holdFront(dir: string): void {
  const tmp = join(dir, `front.lock.tmp-${process.pid}-${randomBytes(4).toString("hex")}`);
  writeFileSync(tmp, String(process.pid), { mode: 0o600 });
  try {
    for (;;) {
      const top = newest(dir);
      if (top && alive(top.holder)) throw new FrontRunning(top.holder, top.file);
      const gen = (top?.gen ?? 0) + 1;
      const file = join(dir, `front.lock.${gen}`);
      try {
        linkSync(tmp, file);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
        continue;
      }
      const all = locks(dir);
      if (all[0].gen > gen) {
        rmSync(file, { force: true });
        continue;
      }
      for (const old of all.slice(1)) rmSync(old.file, { force: true });
      if (mine.size === 0) process.on("exit", () => mine.forEach(release));
      mine.add(file);
      return;
    }
  } finally {
    rmSync(tmp, { force: true });
  }
}
