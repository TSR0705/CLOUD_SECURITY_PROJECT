import type { UserRole } from './navigation';

export type { UserRole };

export interface User {
  id: string;
  email: string;
  role: UserRole;
  createdAt?: string | undefined;
}

export interface LoginResponse {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  user: User;
}

export interface RefreshResponse {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
}

export interface AuthContextValue {
  user: User | null;
  accessToken: string | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refresh: () => Promise<string | null>;
  hasRole: (requiredRoles?: UserRole[] | undefined) => boolean;
}
