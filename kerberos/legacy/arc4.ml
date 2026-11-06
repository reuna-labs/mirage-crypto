(* RC4 ("Alleged Rivest Cipher 4"), private to mirage-crypto-kerberos-legacy.

   Upstream mirage-crypto removed its public ARC4 (6dc6e67): unused there,
   and the table lookups below are indexed by secret state, so it is not
   constant time.  RC4-HMAC (etypes 23/24, RFC 4757) is the one place that
   still needs it; it lives here so nothing else can reach for it.  The
   algorithm is the one that was [Mirage_crypto.ARC4], unchanged. *)

let crypt ~key buf =
  let klen = String.length key in
  if klen < 1 || klen > 256 then
    invalid_arg (Printf.sprintf "Arc4.crypt: key size %d" klen);
  let s = Array.init 256 (fun x -> x) in
  let rec schedule j = function
    | 256 -> ()
    | i ->
        let x = String.get_uint8 key (i mod klen) in
        let si = s.(i) in
        let j = (j + si + x) land 0xff in
        let sj = s.(j) in
        s.(i) <- sj ; s.(j) <- si ;
        (schedule [@tailcall]) j (succ i)
  in
  schedule 0 0;
  let len = String.length buf in
  let res = Bytes.create len in
  let rec mix i j = function
    | n when n = len -> ()
    | n ->
        let i  = succ i land 0xff in
        let si = s.(i) in
        let j  = (j + si) land 0xff in
        let sj = s.(j) in
        s.(i) <- sj ; s.(j) <- si ;
        let k  = s.((si + sj) land 0xff) in
        Bytes.set_uint8 res n (k lxor String.get_uint8 buf n);
        (mix [@tailcall]) i j (succ n)
  in
  mix 0 0 0;
  Bytes.unsafe_to_string res
