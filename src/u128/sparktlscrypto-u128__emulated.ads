with Interfaces; use Interfaces;

--  Pure-Ada constant-time 128-bit unsigned arithmetic emulated via 2x64-bit
--  limbs for 32-bit targets where GNAT's Interfaces.Unsigned_128 is 64-bit.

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

   type Uint128 is record
      Hi : Unsigned_64;
      Lo : Unsigned_64;
   end record;

   Zero   : constant Uint128 := (Hi => 0, Lo => 0);
   One    : constant Uint128 := (Hi => 0, Lo => 1);
   Mask64 : constant Uint128 := (Hi => 0, Lo => 16#FFFF_FFFF_FFFF_FFFF#);

end SPARKTLSCrypto.U128;
