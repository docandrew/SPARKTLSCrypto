--  SPARKTLS SHA-256 — SHA-NI hardware acceleration with software fallback

with Interfaces;              use Interfaces;
with SPARKTLSCrypto.Hashing.SHA256.NI;
package body SPARKTLSCrypto.Hashing.SHA256 with
   SPARK_Mode => On
is
   procedure Process_Block
     (S    : in out State_Array;
      Data : Byte_Seq;
      Pos  : N32)
   with Global => null, Always_Terminates,
        Pre => Data'Last >= 63 and then Data'First <= Pos
               and then Pos <= Data'Last - 63;

   function Has_HW_Accel return Boolean is
     (SPARKTLSCrypto.Hashing.SHA256.NI.Has_SHA_NI);

   ----------------------------------------------------------------------------
   --  Helpers
   ----------------------------------------------------------------------------

   type W_Array is array (0 .. 15) of Unsigned_32;

   K_256 : constant array (0 .. 63) of Unsigned_32 :=
     (16#428a2f98#, 16#71374491#,
      16#b5c0fbcf#, 16#e9b5dba5#,
      16#3956c25b#, 16#59f111f1#,
      16#923f82a4#, 16#ab1c5ed5#,
      16#d807aa98#, 16#12835b01#,
      16#243185be#, 16#550c7dc3#,
      16#72be5d74#, 16#80deb1fe#,
      16#9bdc06a7#, 16#c19bf174#,
      16#e49b69c1#, 16#efbe4786#,
      16#0fc19dc6#, 16#240ca1cc#,
      16#2de92c6f#, 16#4a7484aa#,
      16#5cb0a9dc#, 16#76f988da#,
      16#983e5152#, 16#a831c66d#,
      16#b00327c8#, 16#bf597fc7#,
      16#c6e00bf3#, 16#d5a79147#,
      16#06ca6351#, 16#14292967#,
      16#27b70a85#, 16#2e1b2138#,
      16#4d2c6dfc#, 16#53380d13#,
      16#650a7354#, 16#766a0abb#,
      16#81c2c92e#, 16#92722c85#,
      16#a2bfe8a1#, 16#a81a664b#,
      16#c24b8b70#, 16#c76c51a3#,
      16#d192e819#, 16#d6990624#,
      16#f40e3585#, 16#106aa070#,
      16#19a4c116#, 16#1e376c08#,
      16#2748774c#, 16#34b0bcb5#,
      16#391c0cb3#, 16#4ed8aa4a#,
      16#5b9cca4f#, 16#682e6ff3#,
      16#748f82ee#, 16#78a5636f#,
      16#84c87814#, 16#8cc70208#,
      16#90befffa#, 16#a4506ceb#,
      16#bef9a3f7#, 16#c67178f2#);

   function Ch (X, Y, Z : Unsigned_32) return Unsigned_32 is
     ((X and Y) xor ((not X) and Z));

   function Maj (X, Y, Z : Unsigned_32) return Unsigned_32 is
     ((X and Y) xor (X and Z) xor (Y and Z));

   function Sigma0 (X : Unsigned_32) return Unsigned_32 is
     (Rotate_Right (X, 2) xor
      Rotate_Right (X, 13) xor
      Rotate_Right (X, 22));

   function Sigma1 (X : Unsigned_32) return Unsigned_32 is
     (Rotate_Right (X, 6) xor
      Rotate_Right (X, 11) xor
      Rotate_Right (X, 25));

   function Small_Sigma0 (X : Unsigned_32) return Unsigned_32 is
     (Rotate_Right (X, 7) xor
      Rotate_Right (X, 18) xor
      Shift_Right (X, 3));

   function Small_Sigma1 (X : Unsigned_32) return Unsigned_32 is
     (Rotate_Right (X, 17) xor
      Rotate_Right (X, 19) xor
      Shift_Right (X, 10));

   function Load_BE32 (Data : Byte_Seq; Pos : N32) return Unsigned_32 is
     (Shift_Left (Unsigned_32 (Data (Pos)), 24) or
      Shift_Left (Unsigned_32 (Data (Pos + 1)), 16) or
      Shift_Left (Unsigned_32 (Data (Pos + 2)), 8) or
      Unsigned_32 (Data (Pos + 3)))
   with Pre => Data'Last >= 3 and then Pos >= Data'First
               and then Pos <= Data'Last - 3;

   procedure Process_Block_SW
     (S    : in out State_Array;
      Data : Byte_Seq;
      Pos  : N32)
   with Global => null, Always_Terminates,
        Pre => Data'Last >= 63 and then Data'First <= Pos
               and then Pos <= Data'Last - 63
   is
      A : Unsigned_32 := S (0);
      B : Unsigned_32 := S (1);
      C : Unsigned_32 := S (2);
      D : Unsigned_32 := S (3);
      E : Unsigned_32 := S (4);
      F : Unsigned_32 := S (5);
      G : Unsigned_32 := S (6);
      H : Unsigned_32 := S (7);
      T1 : Unsigned_32;
      T2 : Unsigned_32;
      W  : W_Array;
   begin
      for I in 0 .. 15 loop
         W (I) := Load_BE32 (Data, Pos + N32 (I * 4));
      end loop;

      for I in 0 .. 63 loop
         if I >= 16 then
            W (I mod 16) :=
              Small_Sigma1 (W ((I - 2) mod 16)) +
              W ((I - 7) mod 16) +
              Small_Sigma0 (W ((I - 15) mod 16)) +
              W (I mod 16);
         end if;

         T1 := H + Sigma1 (E) + Ch (E, F, G) + K_256 (I) + W (I mod 16);
         T2 := Sigma0 (A) + Maj (A, B, C);
         H := G;
         G := F;
         F := E;
         E := D + T1;
         D := C;
         C := B;
         B := A;
         A := T1 + T2;
      end loop;

      S (0) := S (0) + A;
      S (1) := S (1) + B;
      S (2) := S (2) + C;
      S (3) := S (3) + D;
      S (4) := S (4) + E;
      S (5) := S (5) + F;
      S (6) := S (6) + G;
      S (7) := S (7) + H;
   end Process_Block_SW;

   procedure Process_Block (S : in out State_Array; Data : Byte_Seq; Pos : N32)
   is
   begin
      if SPARKTLSCrypto.Hashing.SHA256.NI.Has_SHA_NI then
         SPARKTLSCrypto.Hashing.SHA256.NI.Process_Block (S, Data, Pos);
      else
         Process_Block_SW (S, Data, Pos);
      end if;
   end Process_Block;

   procedure State_To_Digest (Output : out Digest; S : State_Array) is
   begin
      Output := (others => 0);
      for I in 0 .. 7 loop
         Output (I32 (I * 4))     := Byte (Shift_Right (S (I), 24));
         Output (I32 (I * 4 + 1)) := Byte (Shift_Right (S (I), 16) and 16#FF#);
         Output (I32 (I * 4 + 2)) := Byte (Shift_Right (S (I), 8) and 16#FF#);
         Output (I32 (I * 4 + 3)) := Byte (S (I) and 16#FF#);
      end loop;
   end State_To_Digest;

   ----------------------------------------------------------------------------
   --  Streaming (incremental) interface
   ----------------------------------------------------------------------------

   procedure Init (Ctx : out Context) is
   begin
      Ctx.State   := Init_State;
      Ctx.Buffer  := (others => 0);
      Ctx.Buf_Len := 0;
      Ctx.Total   := 0;
   end Init;

   procedure Update (Ctx : in out Context; Data : Byte_Seq) is
      Pos       : I32 := Data'First;
      Remaining : N32;
      Space     : N32;
   begin
      if Data'Length = 0 then
         return;
      end if;
      Remaining := N32 (Data'Length);

      --  Fill partial buffer
      if Ctx.Buf_Len > 0 then
         Space := 64 - Ctx.Buf_Len;
         if Remaining < Space then
            Ctx.Buffer (Ctx.Buf_Len .. Ctx.Buf_Len + Remaining - 1) :=
              Data (Pos .. Pos + Remaining - 1);
            Ctx.Buf_Len := Ctx.Buf_Len + Remaining;
            Ctx.Total := Ctx.Total + Unsigned_64 (Remaining);
            return;
         end if;
         Ctx.Buffer (Ctx.Buf_Len .. 63) :=
           Data (Pos .. Pos + Space - 1);
         Process_Block (Ctx.State, Ctx.Buffer, 0);
         Pos := Pos + Space;
         Remaining := Remaining - Space;
         Ctx.Buf_Len := 0;
      end if;

      --  Process full blocks directly
      while Remaining >= 64 loop
         pragma Loop_Variant (Decreases => Remaining);
         pragma Loop_Invariant
           (Pos >= Data'First and then Remaining >= 0
              and then Pos + Remaining - 1 = Data'Last);
         Process_Block (Ctx.State, Data, Pos);
         Pos := Pos + 64;
         Remaining := Remaining - 64;
      end loop;

      --  Buffer remainder
      if Remaining > 0 then
         Ctx.Buffer (0 .. Remaining - 1) := Data (Pos .. Pos + Remaining - 1);
         Ctx.Buf_Len := Remaining;
      end if;

      Ctx.Total := Ctx.Total + Unsigned_64 (Data'Length);
   end Update;

   procedure Final (Ctx : in out Context; Output : out Digest) is
      Bit_Len : constant Unsigned_64 := Ctx.Total * 8;
      --  Next free slot after the 0x80 marker. A local, because it
      --  transiently reaches 64 -- one past the buffer -- which the
      --  Buf_Len component's 0 .. 63 bound rightly forbids.
      P       : N32;
   begin
      --  Append 0x80
      Ctx.Buffer (Ctx.Buf_Len) := 16#80#;
      P := Ctx.Buf_Len + 1;

      --  Need room for 8-byte length; if not, pad+process extra block
      if P > 56 then
         for I in P .. 63 loop
            Ctx.Buffer (I) := 0;
         end loop;
         Process_Block (Ctx.State, Ctx.Buffer, 0);
         P := 0;
      end if;

      --  Pad zeros up to length field
      for I in P .. 55 loop
         Ctx.Buffer (I) := 0;
      end loop;

      --  Big-endian 64-bit length
      for I in 0 .. 7 loop
         Ctx.Buffer (56 + I32 (I)) :=
           Byte (Shift_Right (Bit_Len, (7 - I) * 8) and 16#FF#);
      end loop;

      Process_Block (Ctx.State, Ctx.Buffer, 0);
      State_To_Digest (Output, Ctx.State);
      --  Scrub caller-owned in-out hash context before returning (M-5).
      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      SPARKNaCl.Sanitize (Ctx.Buffer);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Init (Ctx);
   end Final;

   ----------------------------------------------------------------------------
   --  One-shot interface (built on streaming)
   ----------------------------------------------------------------------------

   procedure Hash (Output : out Digest; M : in Byte_Seq) is
      Ctx : Context;
   begin
      Init (Ctx);
      Update (Ctx, M);
      Final (Ctx, Output);
   end Hash;

   function Hash (M : in Byte_Seq) return Digest is
      D : Digest;
   begin
      Hash (D, M);
      return D;
   end Hash;

end SPARKTLSCrypto.Hashing.SHA256;
