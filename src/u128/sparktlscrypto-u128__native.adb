package body SPARKTLSCrypto.U128 with
   SPARK_Mode => On
is

   function To_U128 (X : Unsigned_64) return Uint128 is
   begin
      return (V => Unsigned_128 (X));
   end To_U128;

   function To_U64 (X : Uint128) return Unsigned_64 is
   begin
      return Unsigned_64 (X.V and 16#FFFF_FFFF_FFFF_FFFF#);
   end To_U64;

   function "+" (A, B : Uint128) return Uint128 is
   begin
      return (V => A.V + B.V);
   end "+";

   function "-" (A, B : Uint128) return Uint128 is
   begin
      return (V => A.V - B.V);
   end "-";

   function "*" (A, B : Uint128) return Uint128 is
   begin
      return (V => A.V * B.V);
   end "*";

   function "and" (A, B : Uint128) return Uint128 is
   begin
      return (V => A.V and B.V);
   end "and";

   function "<=" (A, B : Uint128) return Boolean is
   begin
      return A.V <= B.V;
   end "<=";

   function Shift_Right (X : Uint128; Amount : Natural) return Uint128 is
   begin
      return (V => Interfaces.Shift_Right (X.V, Amount));
   end Shift_Right;

end SPARKTLSCrypto.U128;
