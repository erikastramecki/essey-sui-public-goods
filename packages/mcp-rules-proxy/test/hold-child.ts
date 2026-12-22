// Takes the front lock of the folder argv[2] at the clock reading argv[3], says how that went, and holds it until
// stdin ends.
import { holdFront } from "../src/files.js";

while (Date.now() < Number(process.argv[3]));
let went = "held";
try {
  holdFront(process.argv[2]);
} catch (err) {
  went = String((err as { code?: unknown }).code);
}
console.log(went);
process.stdin.resume().on("end", () => process.exit(0));
