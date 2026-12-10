package body SPARKTLSCrypto.U128 with
   SPARK_Mode => On
is

   function To_U128 (X : Unsigned_64) return Uint128 is
   begin
      return (Hi => 0, Lo => X);
   end To_U128;

   function To_U64 (X : Uint128) return Unsigned_64 is
   begin
      return X.Lo;
   end To_U64;

   function "+" (A, B : Uint128) return Uint128 is
      S_Lo  : constant Unsigned_64 := A.Lo + B.Lo;
      Carry : constant Unsigned_64 := Boolean'Pos (S_Lo < A.Lo);
   begin
      return (Hi => A.Hi + B.Hi + Carry, Lo => S_Lo);
   end "+";

   function "-" (A, B : Uint128) return Uint128 is
      Borrow : constant Unsigned_64 := Boolean'Pos (A.Lo < B.Lo);
   begin
      return (Hi => A.Hi - B.Hi - Borrow, Lo => A.Lo - B.Lo);
   end "-";

   function "*" (A, B : Uint128) return Uint128 is
      A_Lo : constant Unsigned_64 := A.Lo and 16#FFFF_FFFF#;
      A_Hi : constant Unsigned_64 := Interfaces.Shift_Right (A.Lo, 32);
      B_Lo : constant Unsigned_64 := B.Lo and 16#FFFF_FFFF#;
      B_Hi : constant Unsigned_64 := Interfaces.Shift_Right (B.Lo, 32);

      P00  : constant Unsigned_64 := A_Lo * B_Lo;
      P01  : constant Unsigned_64 := A_Lo * B_Hi;
      P10  : constant Unsigned_64 := A_Hi * B_Lo;
      P11  : constant Unsigned_64 := A_Hi * B_Hi;

      Mid1 : constant Unsigned_64 :=
        Interfaces.Shift_Right (P00, 32)
        + (P01 and 16#FFFF_FFFF#)
        + (P10 and 16#FFFF_FFFF#);

      Lo   : constant Unsigned_64 :=
        (P00 and 16#FFFF_FFFF#)
        or Interfaces.Shift_Left (Mid1 and 16#FFFF_FFFF#, 32);

      Hi   : constant Unsigned_64 :=
        P11
        + Interfaces.Shift_Right (P01, 32)
        + Interfaces.Shift_Right (P10, 32)
        + Interfaces.Shift_Right (Mid1, 32)
        + (A.Lo * B.Hi)
        + (A.Hi * B.Lo);
   begin
      return (Hi => Hi, Lo => Lo);
   end "*";

   function "and" (A, B : Uint128) return Uint128 is
   begin
      return (Hi => A.Hi and B.Hi, Lo => A.Lo and B.Lo);
   end "and";

   function "<=" (A, B : Uint128) return Boolean is
   begin
      return A.Hi < B.Hi or else (A.Hi = B.Hi and then A.Lo <= B.Lo);
   end "<=";

   function Shift_Right (X : Uint128; Amount : Natural) return Uint128 is
   begin
      if Amount = 0 then
         return X;
      elsif Amount < 64 then
         return
           (Hi => Interfaces.Shift_Right (X.Hi, Amount),
            Lo => Interfaces.Shift_Right (X.Lo, Amount)
                  or Interfaces.Shift_Left (X.Hi, 64 - Amount));
      elsif Amount < 128 then
         return (Hi => 0, Lo => Interfaces.Shift_Right (X.Hi, Amount - 64));
      else
         return Zero;
      end if;
   end Shift_Right;

end SPARKTLSCrypto.U128;
