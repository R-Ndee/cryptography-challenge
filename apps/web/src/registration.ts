export function isValidUsername(username: string): boolean {
  return username.length >= 3 && username.length <= 32 && !/[^a-zA-Z0-9_.]/.test(username);
}
