// TEST ONLY: a worker that uses up its memory limit.
const keep: number[][] = [];
for (;;) keep.push(new Array(1_000_000).fill(1));
