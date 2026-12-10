with Interfaces; use Interfaces;

--  128-bit unsigned integer arithmetic using native Interfaces.Unsigned_128
--  (64-bit targets). Swapped via Naming with __emulated for 32-bit targets.

package SPARKTLSCrypto.U128 with
   Pure,
   SPARK_Mode => On
is
   type Uint128 is private;

   Zero   : constant Uint128;
   One    : constant Uint128;
   Mask64 : constant Uint128;

   function To_U128 (X : Unsigned_64) return Uint128 with Inline;
   function To_U64  (X : Uint128)     return Unsigned_64 with Inline;

   function "+"   (A, B : Uint128) return Uint128 with Inline;
   function "-"   (A, B : Uint128) return Uint128 with Inline;
   function "*"   (A, B : Uint128) return Uint128 with Inline;
   function "and" (A, B : Uint128) return Uint128 with Inline;
   function "<="  (A, B : Uint128) return Boolean with Inline;

   function Shift_Right (X : Uint128; Amount : Natural) return Uint128
   with Inline;

private

   pragma Compile_Time_Error
     (Unsigned_128'Size /= 128,
      "Native U128 requires 128-bit storage; set SPARKTLSCRYPTO_U128=emulated");

   type Uint128 is record
      V : Unsigned_128;
   end record;

   Zero   : constant Uint128 := (V => 0);
   One    : constant Uint128 := (V => 1);
   Mask64 : constant Uint128 := (V => 16#FFFF_FFFF_FFFF_FFFF#);

end SPARKTLSCrypto.U128;
