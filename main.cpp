#include <iostream>
#include <string>  //DES
#include <cmath> //DES
#include <bits/stdc++.h> //RSA
#include <fstream>   //AES
#include <vector>
#include <random>
using namespace std;
string Bin_to_Hex(string s);
string Hex_to_Bin(string s);
string Dec_to_Bin(int n);
class DES_Encryption
{
	const int pc_1[56] = 
	{           57 ,49 ,41 ,33 ,25 ,17 ,9  ,
				1  ,58 ,50 ,42 ,34 ,26 ,18 ,
				10 ,2  ,59 ,51 ,43 ,35 ,27 ,
				19 ,11 ,3  ,60 ,52 ,44 ,36 ,
				63 ,55 ,47 ,39 ,31 ,23 ,15 ,
				7  ,62 ,54 ,46 ,38 ,30 ,22 ,
				14 ,6  ,61 ,53 ,45 ,37 ,29 ,
				21 ,13 ,5  ,28 ,20 ,12 ,4 };

	int num_leftShift[16] = { 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };
	const int pc_2[48] = 
	{           14 ,17 ,11 ,24 ,1  ,5  ,
				3  ,28 ,15 ,6  ,21 ,10 ,
				23 ,19 ,12 ,4  ,26 ,8  ,
				16 ,7  ,27 ,20 ,13 ,2  ,
				41 ,52 ,31 ,37 ,47 ,55 ,
				30 ,40 ,51 ,45 ,33 ,48 ,
				44 ,49 ,39 ,56 ,34 ,53 ,
				46 ,42 ,50 ,36 ,29 ,32 };
				
	const int IP_t[64] = 
	{          	58 ,50 ,42 ,34 ,26 ,18 ,10 ,2 ,  
				60 ,52 ,44 ,36 ,28 ,20 ,12 ,4 ,
				62 ,54 ,46 ,38 ,30 ,22 ,14 ,6 ,
				64 ,56 ,48 ,40 ,32 ,24 ,16 ,8 ,
				57 ,49 ,41 ,33 ,25 ,17 ,9  ,1 ,
				59 ,51 ,43 ,35 ,27 ,19 ,11 ,3 ,
				61 ,53 ,45 ,37 ,29 ,21 ,13 ,5 ,
				63 ,55 ,47 ,39 ,31 ,23 ,15 ,7 };
				
	const int E_t[48] = { 
	            32 ,1  ,2  ,3  ,4  ,5  , 
				4  ,5  ,6  ,7  ,8  ,9  ,
				8  ,9  ,10 ,11 ,12 ,13 ,
				12 ,13 ,14 ,15 ,16 ,17 ,
				16 ,17 ,18 ,19 ,20 ,21 ,
				20 ,21 ,22 ,23 ,24 ,25 ,
				24 ,25 ,26 ,27 ,28 ,29 ,
				28 ,29 ,30 ,31 ,32 ,1 };
				
	int S[8][4][16] = {                       
		{
			{ 14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7 },
			{ 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8 },
			{ 4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0 },
			{ 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13 }
		},
		{
			{ 15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10 },
			{ 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5 },
			{ 0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15 },
			{ 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9 }
		},
		{
			{ 10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8 },
			{ 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1 },
			{ 13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7 },
			{ 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12 }
		},
		{
			{ 7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15 },
			{ 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9 },
			{ 10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4 },
			{ 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14 }
		},
		{
			{ 2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9 },
			{ 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6 },
			{ 4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14 },
			{ 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3 }
		},
		{
			{ 12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11 },
			{ 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8 },
			{ 9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6 },
			{ 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13 }
		},
		{
			{ 4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1 },
			{ 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6 },
			{ 1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2 },
			{ 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12 }
		},
		{
			{ 13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7 },
			{ 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2 },
			{ 7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8 },
			{ 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11 }
		}
	};

	const int P[32] = { 
	            16 ,7  ,20 ,21 ,
				29 ,12 ,28 ,17 ,
				1  ,15 ,23 ,26 ,
				5  ,18 ,31 ,10 ,
				2  ,8  ,24 ,14 ,
				32 ,27 ,3  ,9  ,
				19 ,13 ,30 ,6  ,
				22 ,11 ,4  ,25 };

	const int P_1[64] = 
	{       	40 ,8  ,48 ,16 ,56 ,24 ,64 ,32 ,
				39 ,7  ,47 ,15 ,55 ,23 ,63 ,31 ,
				38 ,6  ,46 ,14 ,54 ,22 ,62 ,30 ,
				37 ,5  ,45 ,13 ,53 ,21 ,61 ,29 ,
				36 ,4  ,44 ,12 ,52 ,20 ,60 ,28 ,
				35 ,3  ,43 ,11 ,51 ,19 ,59 ,27 ,
				34 ,2  ,42 ,10 ,50 ,18 ,58 ,26 ,
				33 ,1  ,41 ,9  ,49 ,17 ,57 ,25 };

	string shift_bit(string s, int n)
	{
		string k = "";

		for (int i = n; i < s.size(); i++)
			k += s[i];

		for (int i = 0; i < n; i++)
			k += s[i];

		return k;
	}
	
	void expand_R(string r, string r32) 
	{
		r = "";
		for (int j = 0; j < 48; j++)
		{
			r += r32[E_t[j] - 1];
		}
	}

	string xor_add(string s1, string s2)
	{
		string result = "";
		for (int j = 0; j < s1.size(); j++) {
			if (s1[j] != s2[j]) result += '1';
			else result += '0';
		}
		return result;
	}

	string get_element_from_box(string s, int k)
	{
		int dec1 = 0, dec2 = 0, pwr = 0;
		dec1 = (int)(s[0] - '0') * 2 + (int)(s[5] - '0');
		for (int i = s.size() - 2; i >= 1; i--)
		{
			dec2 += (int)(s[i] - '0') * pow(2, pwr++);
		}

		return Dec_to_Bin(S[k][dec1][dec2]);
	}

public:

	void encrypt(const string& plain_txt, const string& key)
	{
		string key_64 = Hex_to_Bin(key);
		string key_56 = "";
		string key_firstHalf = "", key_secondHalf = "";
		for (int i = 0; i < 56; i++)
			key_56 += key_64[pc_1[i] - 1];
			
		for (int i = 0; i < 28; i++)
			key_firstHalf += key_56[i];

		for (int i = 28; i < 56; i++) {
			key_secondHalf += key_56[i];
		}
		string L_key[16], R_key[16];
		L_key[0] = shift_bit(key_firstHalf, num_leftShift[0]);  
		R_key[0] = shift_bit(key_secondHalf, num_leftShift[0]);

		for (int i = 1; i < 16; i++)
		{
			L_key[i] = shift_bit(L_key[i - 1], num_leftShift[i]);
			R_key[i] = shift_bit(R_key[i - 1], num_leftShift[i]);
		}

		string key_48[16], keys_56[16];

		for (int i = 0; i < 16; i++)
		{
			keys_56[i] = L_key[i] + R_key[i]; 
		}
		for (int i = 0; i < 16; i++)
		{
			key_48[i] = "";
			for (int j = 0; j < 48; j++)
				key_48[i] += keys_56[i][pc_2[j] - 1]; 
		}

		string plain_txt_64 = Hex_to_Bin(plain_txt); 
		string IP = ""; 
		for (int i = 0; i < 64; i++)
			IP += plain_txt_64[IP_t[i] - 1];

		string L = "", R = "";

		for (int i = 0; i < 32; i++)
			L += IP[i];

		for (int i = 32; i < 64; i++)
			R += IP[i];

		string L_32[16], R_32[16];
		string R_xor_K[16];
		string R_48[16]; 
		string S_R[16], s[16][8];
		string s_1[16];
		string P_R[16];
		
		R_48[0] = "";
		for (int j = 0; j < 48; j++)
			R_48[0] += R[E_t[j] - 1];

		R_xor_K[0] = xor_add(R_48[0], key_48[0]); 

		for (int j = 0; j <48; j += 6) 
			for (int k = j; k < j + 6; k++)
				s[0][j / 6] += R_xor_K[0][k];

		s_1[0] = "";
		for (int j = 0; j < 8; j++)
			s_1[0] += get_element_from_box(s[0][j], j);

		for (int j = 0; j < 32; j++)
			P_R[0] += s_1[0][P[j] - 1];

		L_32[0] = R;
		R_32[0] = "";
		R_32[0] = xor_add(P_R[0], L);

		for (int i = 1; i < 16; i++)
		{
			L_32[i] = R_32[i - 1];
			R_48[i] = "";
			for (int j = 0; j < 48; j++)
				R_48[i] += R_32[i - 1][E_t[j] - 1];

			R_xor_K[i] = xor_add(R_48[i], key_48[i]); 

			for (int j = 0; j <48; j += 6)
				for (int k = j; k < j + 6; k++)
					s[i][j / 6] += R_xor_K[i][k];

			s_1[i] = "";
			for (int j = 0; j < 8; j++)
				s_1[i] += get_element_from_box(s[i][j], j);

			for (int j = 0; j < 32; j++)
				P_R[i] += s_1[i][P[j] - 1];

			L_32[i] = R_32[i - 1];
			R_32[i] = "";
			R_32[i] = xor_add(P_R[i], L_32[i - 1]);

		}

		string encrypted_bin = "", RL;
		RL = R_32[15] + L_32[15];

		for (int i = 0; i < 64; i++)
			encrypted_bin += RL[P_1[i] - 1];

		cout << Bin_to_Hex(encrypted_bin) << endl;

	}
};
class AES
{
    public:
    unsigned char sBox[256] =   {

0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 
0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 
0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 
0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 
0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 
0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 
0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 
0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 
0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 
0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 
0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 
0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 
0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 
0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 
0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 
0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16 
}; 

unsigned char rcon[256] = {
    0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 
    0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 
    0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 
    0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 
    0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 
    0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 
    0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 
    0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 
    0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 
    0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 
    0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 
    0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 
    0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 
    0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 
    0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 
    0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d
};
void key_schedule_core(unsigned char *t, int rcon_i)
{
    unsigned char temp;
    temp = t[0];
    for (int i = 0; i < 3; ++i){
        t[i] = t[i+1];
    }
    t[3] = temp;

    for(int i = 0; i < 4; ++i)
    { 
    	t[i] = sBox[(t[i])];
    }
    t[0] = t[0] ^ rcon[rcon_i];
}

void expandKey(unsigned char *key, int key_size, unsigned char *expanded_key, int expanded_key_size)
{
	int rcon_i = 1; 
	int current_size_of_key = 0; 
	unsigned char t[4] = {0}; 


	for(int i = 0; i < key_size; ++i)
	{
		expanded_key[i] = key[i];
		current_size_of_key++;
	}
	while (current_size_of_key < expanded_key_size)
	{ 
		for(int i = 0; i < 4; ++i){
			t[i] = expanded_key[(current_size_of_key-4) + i]; 
		}
		if(current_size_of_key % key_size == 0)
		{ 
			key_schedule_core(t, rcon_i); 
			rcon_i++;
		}
		for(int i = 0; i < 4; ++i)
		{
			expanded_key[current_size_of_key] = expanded_key[(current_size_of_key - key_size)] ^ t[i];
			current_size_of_key++;
		}
	}
}
void populateState(unsigned char* to_encrypt, unsigned char** state)
{
	for(int i = 0; i < 4; ++i)
	{
		for(int j = 0; j < 4; ++j){
			state[j][i] = to_encrypt[j + 4*i]; 
		}
	}
}
void populateRoundKey(unsigned char* expanded_key, unsigned char** round_key, int iter)
{
	for(int i = 0; i < 4; ++i)
	{
		for(int j = 0; j < 4; ++j)
		{
			round_key[j][i] = expanded_key[16*iter + j + 4*i]; 
		}
	}	
}

void populateOutput(unsigned char* cipher, unsigned char** state)
{
	for(int i = 0; i < 4; ++i)
	{
		for(int j = 0; j < 4; ++j){
			cipher[j + 4*i] = state[j][i];  
		}
	}	
}

void subBytes(unsigned char** state)
{
    for(int i=0; i<4; ++i)
    {
        for(int j=0 ;j<4 ;++j)
        {
            state[i][j] = sBox[(state[i][j])];
        }
    }
}

void shiftRows(unsigned char** state){
    unsigned char temp; 
    temp = state[1][0];
    state[1][0] = state[1][1];
    state[1][1] = state[1][2];
    state[1][2] = state[1][3];
    state[1][3] = temp;

    
    temp = state[2][0];
    state[2][0] = state[2][2];
    state[2][2] = temp;
    temp = state[2][1];
    state[2][1] = state[2][3];
    state[2][3] = temp;

   
    temp = state[3][0];
    state[3][0] = state[3][3];
    state[3][3] = state[3][2];
    state[3][2] = state[3][1];
    state[3][1] = temp;
}

void addRoundKey(unsigned char** state, unsigned char** round_key)
{
	for(int i = 0; i < 4; ++i){
        for(int j = 0 ;j < 4; ++j)
        {
            state[i][j] = state[i][j] ^ round_key[i][j]; 
        }
	}
}

void mixSingleColumn(unsigned char *r)
{
        unsigned char a[4];
        unsigned char b[4];
        unsigned char c;
        unsigned char h;
        
        for(c=0;c<4;c++) {
                a[c] = r[c];
             
                h = (unsigned char)((signed char)r[c] >> 7);  
                b[c] = r[c] << 1; 
                b[c] ^= 0x1B & h; 
        }
        r[0] = b[0] ^ a[3] ^ a[2] ^ b[1] ^ a[1]; 
        r[1] = b[1] ^ a[0] ^ a[3] ^ b[2] ^ a[2]; 
        r[2] = b[2] ^ a[1] ^ a[0] ^ b[3] ^ a[3]; 
        r[3] = b[3] ^ a[2] ^ a[1] ^ b[0] ^ a[0]; 
}

void mixColumns(unsigned char** state){
    unsigned char *temp = new unsigned char[4];

    for(int i = 0; i < 4; ++i)
    {
        for(int j = 0; j < 4; ++j)
        {
            temp[j] = state[j][i]; 
        }
        mixSingleColumn(temp); 
        for(int j = 0; j < 4; ++j)
        {
            state[j][i] = temp[j]; 
        }
    }
    delete temp;
}
};

class RSA_E_D
{
   set<int>prime; 
   int public_key;
   int private_key;
   int n;
   public:
   void primefiller()
{
	vector<bool> seive(250, true);
	seive[0] = false;
	seive[1] = false;
	for (int i = 2; i < 250; i++) {
		for (int j = i * 2; j < 250; j += i) {
			seive[j] = false;
		}
	} 
	for (int i = 0; i < seive.size(); i++) {
		if (seive[i])
			prime.insert(i);
	}
}

int pickrandomprime()
{
	int k = rand() % prime.size();
	auto it = prime.begin();
	while (k--)
		it++;
	int ret = *it;
	prime.erase(it);
	return ret;
}
void setkeys()
{
	int prime1 = pickrandomprime(); 
	int prime2 = pickrandomprime(); 
	n = prime1 * prime2;
	int fi = (prime1 - 1) * (prime2 - 1);
	int e = 2;
	while (1) {
		if (__gcd(e, fi) == 1)
			break;
		e++;
	} 
	public_key = e;
	int d = 2;
	while (1) {
		if ((d * e) % fi == 1)
			break;
		d++;
	}
	private_key = d;
    }
   
    long long int encrypt(double message)
    {
    	int e = public_key;
    	long long int encrpyted_text = 1;
	    while (e--)
	    {
		encrpyted_text *= message;
		encrpyted_text %= n;
        }
    	return encrpyted_text;
    }
    
     long long int decrypt(int encrpyted_text)
     {
	  int d = private_key;
	  long long int decrypted = 1;
	  while (d--)
	  {
		decrypted *= encrpyted_text;
		decrypted %= n;
	  }
    	return decrypted;
     }

     vector<int> encoder(string message)
     {
     	vector<int> form;
    	
	    for (auto& letter : message)
		form.push_back(encrypt((int)letter));
        return form;
     }
     string decoder(vector<int> encoded)
     {
     	string s;
     	
    	for (auto& num : encoded)
		s += decrypt(num);
    	return s;
     }
};
//difie hellman.
long long int power(long long int a, long long int b,
					long long int P)
{
	if (b == 1)
		return a;

	else
		return (((long long int)pow(a, b)) % P);
}
class elgamal
{
    public:
    long long int gcd(long long int a, long long int b) {
    if (a == 0)
        return b;
    return gcd(b % a, a);
    }
long long int power(long long int a, long long int b, long long int c) {
    long long int result = 1;
    a = a % c;
    while (b > 0) {
        if (b & 1)
            result = (result * a) % c;
        b = b >> 1;
        a = (a * a) % c;
    }
    return result;
}

long long int generatePrime(int bits) {
    long long int num = rand() % (1 << bits) + (1 << (bits - 1));
    while (true) {
        bool prime = true;
        for (long long int i = 2; i * i <= num; ++i) {
            if (num % i == 0) {
                prime = false;
                break;
            }
        }
        if (prime)
            return num;
        num++;
    }
}

long long int generateRandom(long long int q) {
    return rand() % (q - 2) + 2;
}

void generateKeys(long long int& p, long long int& g, long long int& x, long long int& y) {
    p = generatePrime(16); 
    g = generateRandom(p); 
    x = generateRandom(p - 1); 
    y = power(g, x, p); 
}

void encrypt(long long int p, long long int g, long long int y, string plaintext, long long int& a, long long int& b) {
    long long int k = generateRandom(p - 1);  
    a = power(g, k, p); 
    b = 0;
    for (size_t i = 0; i < plaintext.length(); ++i) {
        b = (b + plaintext[i]) % p;
    }
    b = (b * power(y, k, p)) % p; 
}};
class DS{
    
  public:
    long long modPow(long long a, long long b, long long mod) {
    long long result = 1;
    a = a % mod;
    while (b > 0) {
        if (b & 1) {
            result = (result * a) % mod;
        }
        b = b >> 1;
        a = (a * a) % mod;
    }
    return result;
}

long long gcd(long long a, long long b) {
    if (b == 0) return a;
    return gcd(b, a % b);
}

long long modInverse(long long a, long long m) {
    long long m0 = m, t, q;
    long long x0 = 0, x1 = 1;
    if (m == 1) return 0;
    while (a > 1) {
        q = a / m;
        t = m;

        m = a % m, a = t;
        t = x0;
        x0 = x1 - q * x0;
        x1 = t;
    }

    if (x1 < 0) x1 += m0;
    return x1;
}

void generateRSAKeys(long long& n, long long& e, long long& d, long long p, long long q) {
    n = p * q;
    long long phi = (p - 1) * (q - 1);
    e = 3;
    while (gcd(phi, e) != 1) {
        e += 2;
    }
    d = modInverse(e, phi);
}

long long rsaEncrypt(long long msg, long long e, long long n) {
    return modPow(msg, e, n);
}

long long rsaDecrypt(long long cipher, long long d, long long n) {
    return modPow(cipher, d, n);
}

unsigned char generate_key() {
    return 0xAA; 
}

vector<unsigned char> simple_encrypt(const vector<unsigned char>& plaintext, unsigned char key) {
    vector<unsigned char> ciphertext(plaintext.size());
    for (size_t i = 0; i < plaintext.size(); ++i) {
        ciphertext[i] = plaintext[i] ^ key;
    }
    return ciphertext;
}

vector<unsigned char> simple_decrypt(const vector<unsigned char>& ciphertext, unsigned char key) {
    vector<unsigned char> plaintext(ciphertext.size());
    for (size_t i = 0; i < ciphertext.size(); ++i) {
        plaintext[i] = ciphertext[i] ^ key;
    }
    return plaintext;
}

unsigned int simple_sign(const vector<unsigned char>& data) {
    return accumulate(data.begin(), data.end(), 0);
}

bool simple_verify(const vector<unsigned char>& data, unsigned int signature) {
    return simple_sign(data) == signature;
}
};
int main()
{
    int choice;
    cout<<" _______________________________________"<<endl;
    cout<<"|                                       |"<<endl;
    cout<<"|         1-DES     ALGORITHM.          |"<<endl;
    cout<<"|         2-AES     ALGORITHM.          |"<<endl;
    cout<<"|         3-RSA     ALGORITHM.          |"<<endl;
    cout<<"|         4-DF      ALGORITHM.          |"<<endl;
    cout<<"|         5-ELGAMAL ALGORITHM.          |"<<endl;
    cout<<"|         6-DS  BASED ON  RSA.          |"<<endl;
    cout<<"|_______________________________________|"<<endl;
    cout<<"-CHOSSE AN ALGORITHM YOU WANT TO ENCRYPT YOUR TEXT WITH IT: ";
    cin>>choice;
    cout<<endl;
    
    switch(choice)
    {
        case 1:
        {
            DES_Encryption DES;
	        bool is_valid;
	        string plain_txt, key;
	        cout << "Enter PLAIN TEXT of EXACTLY 16 character written in hexadecimal : ";
	        do 
	        {
	        	is_valid = true;
		        cin >> plain_txt;
		        if (plain_txt.size() != 16)
		     	is_valid = false;
	        	else
		        {
		        	for (int i = 0; i < plain_txt.size(); i++)
			     	if (!((plain_txt[i] <= 'f' && plain_txt[i] >= 'a') ||
					(plain_txt[i] <= 'F' && plain_txt[i] >= 'A') ||
					(plain_txt[i] >= '0' && plain_txt[i] <= '9')))
				{
					is_valid = false;
					break;
				}
		        }
	    	if (!is_valid)
			cout << "invalid input, try again : ";
	        } while (!is_valid);

	        cout << "Enter a KEY of EXACTLY 16 character written in hexadecimal : ";

	        do {
	     	is_valid = true;
	    	cin >> key;
		    if (key.size() != 16)
			is_valid = false;
	    	else
	     	{
			  for (int i = 0; i < key.size(); i++)
				if (!((key[i] <= 'f' && key[i] >= 'a') ||
					(key[i] <= 'F' && key[i] >= 'A') ||
					(key[i] >= '0' && key[i] <= '9')))
				{
					is_valid = false;
					break;
				}
	    	}
	    	if (!is_valid)
			cout << "invalid input, try again : ";
	        } while (!is_valid);
        	DES.encrypt(plain_txt, key);
        }break;
        
        case 2:
        {
            AES A;
            unsigned char *key;
	        unsigned char *input;
	        
	        key = new unsigned char[16];
	        input = new unsigned char[16];
	       char block[16];
	        cout<<"-Enter the key (16 bytes): ";
	        cin.read(block,16); //Read a 16 bytes, store in block. This represents the key
	        
	       for(int i = 0; i < 16; ++i){
	    	key[i] = (unsigned char) block[i];
	            }
	
         unsigned char expanded_key[176];
         A.expandKey(key, 16, expanded_key, 176);
         unsigned char** state;
         state = new unsigned char*[4];
         for(int i = 0; i < 4; ++i){
    	state[i] = new unsigned char[4];
    }
    
    unsigned char** round_key;
    round_key = new unsigned char*[4];
    for(int i = 0; i < 4; ++i){
    	round_key[i] = new unsigned char[4];
    }

    unsigned char *to_encrypt;
    to_encrypt = new unsigned char[16]; 
    cout<<"-Enter the plain text(16 bytes): ";
    while(cin.read(block,16)){
    	for(int i = 0; i < 16; ++i){
    		to_encrypt[i] = (unsigned char) block[i]; 
    	}

    	A.populateState(to_encrypt, state);
    	A.populateRoundKey(expanded_key, round_key, 0);
    	A.addRoundKey(state, round_key);

    	for(int iter = 1; iter < 10; ++iter){
    		A.populateRoundKey(expanded_key, round_key, iter);
    		A.subBytes(state);
			A.shiftRows(state); 
			A.mixColumns(state); //TODO
			A.addRoundKey(state, round_key); 
    	}

    	A.populateRoundKey(expanded_key, round_key, 10);
    	A.subBytes(state);
    	A.shiftRows(state);
    	A.addRoundKey(state, round_key);
    	A.populateOutput(to_encrypt, state);
    	
    	for(int i = 0; i < 16; ++i){
    		cout << to_encrypt[i];
    	}
    }
        }break;
        
        case 3:
        {
            RSA_E_D RSA;
            RSA.primefiller();
	        RSA.setkeys();
	        string message;
	        cout<<"-Enter the plain text you want to encrypt: ";
	        cin>>message;
	        vector<int> coded = RSA.encoder(message);
	        cout << "Initial message:\n" << message;
	        cout << "\n\nThe encoded message(encrypted by public "
			"key)\n";
	        for (auto& p : coded)
	     	cout << p;
	        cout << "\n\nThe decoded message(decrypted by private "
			"key)\n";
          	cout << RSA.decoder(coded) << endl;
        }break;
        
        case 4:
        {
            long long int P, G, x, a, y, b, ka, kb;
	        cout << "-Enter the value of P (prim number): " ;
            cin>>P;
	        cout << "-Enter the value of G (primitive root): ";
            cin>>G;
	        cout << "-Enter the private key a for Alice: ";
            cin>>a;
	        x = power(G, a, P); 
	        cout << "-Enter the private key b for Bob: " ;
            cin>>b;
        	y = power(G, b, P);
        	ka = power(y, a, P); 
        	kb = power(x, b, P); 
        	cout<<endl;
        	cout << "-Secret key for the Alice is : " << ka << endl;
	        cout << "-Secret key for the Bob is : " << kb << endl;
        }break;
        
        case 5:
        {
            elgamal EE;
            srand(time(0));
            long long int p, g, x, y;
            EE.generateKeys(p, g, x, y);
            string plaintext;
            cout << "-Enter the original Message: ";
            cin>>plaintext;
            long long int a, b;
            EE.encrypt(p, g, y, plaintext, a, b);
            cout << "Ciphertext: (" << a << ", " << b << ")"<<endl;
        }break;
        
        case 6:
        {
            DS ds;
               long long p = 61, q = 53;
    long long n, e, d;
    ds.generateRSAKeys(n, e, d, p, q);
    cout << "-Enter the message to encrypt and sign: ";
    string message;
    cin>>message;
    vector<unsigned char> plaintext(message.begin(), message.end());
    unsigned char key = ds.generate_key();
    vector<unsigned char> ciphertext = ds.simple_encrypt(plaintext, key);
    unsigned int hash =ds. simple_sign(ciphertext);
    long long signature = ds.rsaEncrypt(hash, d, n);
    unsigned int receivedHash = ds.simple_sign(ciphertext);
    long long decryptedHash = ds.rsaDecrypt(signature, e, n);
    cout << "Received Message: " << message << endl;
    cout << "Computed Hash: " << receivedHash << endl;
    cout << "Decrypted Hash: " << decryptedHash << endl;
    if (receivedHash == decryptedHash) {
        cout << "Signature valid. Message integrity verified." << endl;
    } else {
        cout << "Signature verification failed. Message integrity compromised." << endl;
    }

    vector<unsigned char> decrypted_plaintext = ds.simple_decrypt(ciphertext, key);
    string decrypted_message(decrypted_plaintext.begin(), decrypted_plaintext.end());
    cout << "Decrypted Message: " << decrypted_message << endl;
        }break;
        
    }

}

string Bin_to_Hex(string s)
{
	string hex = "";
	for (int i = 0; i < s.size(); i += 4)
	{
		string k = "";
		for (int j = i; j < i + 4; j++)
			k += s[j];
		if (k == "0000")
			hex += '0';
		else if (k == "0001")
			hex += '1';
		else if (k == "0010")
			hex += '2';
		else if (k == "0011")
			hex += '3';
		else if (k == "0100")
			hex += '4';
		else if (k == "0101")
			hex += '5';
		else if (k == "0110")
			hex += '6';
		else if (k == "0111")
			hex += '7';
		else if (k == "1000")
			hex += '8';
		else if (k == "1001")
			hex += '9';
		else if (k == "1010")
			hex += 'A';
		else if (k == "1011")
			hex += 'B';
		else if (k == "1100")
			hex += 'C';
		else if (k == "1101")
			hex += 'D';
		else if (k == "1110")
			hex += 'E';
		else if (k == "1111")
			hex += 'F';
	}
	return hex;
}

string Hex_to_Bin(string s)
{
	string bin = "";
	for (int i = 0; i < s.size(); i++)
	{
		switch (s[i])
		{
		case '0': bin += "0000"; break;
		case '1': bin += "0001"; break;
		case '2': bin += "0010"; break;
		case '3': bin += "0011"; break;
		case '4': bin += "0100"; break;
		case '5': bin += "0101"; break;
		case '6': bin += "0110"; break;
		case '7': bin += "0111"; break;
		case '8': bin += "1000"; break;
		case '9': bin += "1001"; break;
		case 'A':
		case 'a': bin += "1010"; break;
		case 'B':
		case 'b': bin += "1011"; break;
		case 'C':
		case 'c': bin += "1100"; break;
		case 'D':
		case 'd': bin += "1101"; break;
		case 'E':
		case 'e': bin += "1110"; break;
		case 'F':
		case 'f': bin += "1111"; break;

		}
	}
	return bin;
}

string Dec_to_Bin(int n)
{
	string bin = "";
	while (n > 0)
	{
		bin = (char)(n % 2 + '0') + bin;
		n /= 2;
	}
	while (bin.size() < 4)
		bin = '0' + bin;
	return bin;
}