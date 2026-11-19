'use client';

import React from 'react';
import { UserFormModal } from './user-form-modal';
import type { UpdateUserInput, User } from '../../lib/types/domain';

export interface EditUserModalProps {
  user: User | null;
  isOpen: boolean;
  onClose: () => void;
  onUpdateUser: (id: string, data: UpdateUserInput) => Promise<void>;
}

export function EditUserModal({ user, isOpen, onClose, onUpdateUser }: EditUserModalProps) {
  return (
    <UserFormModal
      mode="edit"
      user={user}
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={(v) =>
        onUpdateUser(user!.id, {
          name: v.name,
          username: v.username,
          role: v.role,
          status: v.status,
          ...(v.password ? { password: v.password } : {}),
        })
      }
    />
  );
}
