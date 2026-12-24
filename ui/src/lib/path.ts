/** A program's name: the last part of its path, on every system. */
export const programName = (path: string) => path.split(/[\\/]/).pop() || path;
