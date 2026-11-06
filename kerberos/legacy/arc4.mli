(** RC4, for RC4-HMAC only.  Not constant time; not exported. *)

val crypt : key:string -> string -> string
(** [crypt ~key buf] XORs [buf] with the RC4 keystream for [key], starting
    from the first keystream byte (no drop).  RC4 is its own inverse, so this
    both encrypts and decrypts.
    @raise Invalid_argument if [key] is not 1 to 256 bytes. *)
