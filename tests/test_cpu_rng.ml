(* The CPU RNG, wherever this host has one: RDRAND and RDSEED on x86, RNDR and
   RNDRRS on aarch64 with FEAT_RNG. A host without one passes by saying so; the
   point is that one which has it is detected, delivers, and is counted. *)

open Mirage_crypto_rng

let names () =
  Entropy.sources ()
  |> List.map (Format.asprintf "%a" Entropy.pp_source)
  |> String.concat ", "

let () =
  entropy_test ();
  match Entropy.cpu_rng_bootstrap, Entropy.cpu_rng with
  | Error `Not_supported, Error `Not_supported ->
    print_endline "CPU RNG: none on this host; timer and whirlwind only"
  | Ok _, Error _ | Error _, Ok _ ->
    failwith "bootstrap and feeding disagree about whether there is a CPU RNG"
  | Ok bootstrap, Ok feed ->
    let a = bootstrap 1 and b = bootstrap 1 in
    if String.length a < 10 then failwith "short CPU RNG bootstrap";
    if String.equal a b then failwith "CPU RNG bootstrap repeated itself";
    let g = create ~seed:a (module Fortuna) in
    let before = Entropy.rdrand_calls () + Entropy.rdseed_calls () in
    feed (Some g) ();
    let after = Entropy.rdrand_calls () + Entropy.rdseed_calls () in
    if after - before <> pools (Some g) then
      failwith (Printf.sprintf "fed %d pools with %d CPU RNG calls"
                  (pools (Some g)) (after - before));
    Printf.printf "CPU RNG: sources %s; rdrand/rndr %d calls (%d failed), \
                   rdseed/rndrrs %d calls (%d failed)\n"
      (names ()) (Entropy.rdrand_calls ()) (Entropy.rdrand_failures ())
      (Entropy.rdseed_calls ()) (Entropy.rdseed_failures ())
