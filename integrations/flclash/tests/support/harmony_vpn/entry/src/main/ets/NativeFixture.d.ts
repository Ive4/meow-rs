declare module 'libmeowtunfixture.so' {
  interface NativeFixture {
    start(fd: number, home: string, init: string): void;
    stop(fd: number): boolean;
    probe(throughVpn: boolean): void;
  }
  const fixture: NativeFixture;
  export default fixture;
}
