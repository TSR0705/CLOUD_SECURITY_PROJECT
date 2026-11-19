/**
 * @sug/dashboard - User Management service (live API only).
 */
import { apiClient } from './client';
import { qs } from './qs';
import type {
  AddUserInput,
  PaginatedUsers,
  UpdateUserInput,
  User,
  UserQueryParams,
} from '../types/domain';

export class UsersService {
  getUsers(params: UserQueryParams = {}): Promise<PaginatedUsers> {
    return apiClient.get<PaginatedUsers>(
      `/api/v1/users${qs({ page: params.page ?? 1, pageSize: params.pageSize ?? 5, search: params.search, role: params.role, status: params.status })}`,
    );
  }

  addUser(data: AddUserInput): Promise<User> {
    return apiClient.post<User>('/api/v1/users', data);
  }

  updateUser(id: string, data: UpdateUserInput): Promise<User> {
    return apiClient.put<User>(`/api/v1/users/${encodeURIComponent(id)}`, data);
  }

  deleteUser(id: string): Promise<void> {
    return apiClient.delete<void>(`/api/v1/users/${encodeURIComponent(id)}`);
  }
}

export const usersService = new UsersService();
